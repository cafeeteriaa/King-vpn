import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

/// Result returned by the owner-authenticated KING gateway management API.
class KingGatewayResponse {
  const KingGatewayResponse({
    required this.statusCode,
    required this.body,
  });

  final int statusCode;
  final Map<String, dynamic> body;

  bool get isSuccess => statusCode >= 200 && statusCode < 300;
}

/// Typed error for a rejected or malformed gateway management request.
class KingGatewayException implements Exception {
  const KingGatewayException(this.message, {this.statusCode, this.details});

  final String message;
  final int? statusCode;
  final Map<String, dynamic>? details;

  @override
  String toString() =>
      'KingGatewayException(${statusCode ?? 'transport'}): $message';
}

/// HTTPS/mTLS client for an owner-managed KING FRR gateway.
///
/// The client refuses clear-text HTTP and never accepts a caller-provided
/// certificate-validation bypass. The CA and owner client identity must be
/// supplied by the app's secure credential workflow.
class KingGatewayClient {
  KingGatewayClient({
    required Uri baseUri,
    required List<int> trustedCaPem,
    required List<int> ownerCertificatePem,
    required List<int> ownerPrivateKeyPem,
    this.timeout = const Duration(seconds: 12),
    this.maxResponseBytes = 1024 * 1024,
  })  : _baseUri = _validateBaseUri(baseUri),
        _httpClient = _createHttpClient(
          trustedCaPem,
          ownerCertificatePem,
          ownerPrivateKeyPem,
          timeout: timeout,
          maxResponseBytes: maxResponseBytes,
        ) {
  }

  final Uri _baseUri;
  final HttpClient _httpClient;
  final Duration timeout;
  final int maxResponseBytes;
  bool _closed = false;

  static Uri _validateBaseUri(Uri uri) {
    if (uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        (uri.path.isNotEmpty && uri.path != '/') ||
        uri.hasQuery ||
        uri.hasFragment) {
      throw ArgumentError.value(
        uri,
        'baseUri',
        'must be a root https URI without user info, query or fragment',
      );
    }
    return uri;
  }

  static HttpClient _createHttpClient(
    List<int> caPem,
    List<int> certificatePem,
    List<int> privateKeyPem, {
    required Duration timeout,
    required int maxResponseBytes,
  }) {
    if (caPem.isEmpty || certificatePem.isEmpty || privateKeyPem.isEmpty) {
      throw ArgumentError('CA, owner certificate and private key are required');
    }
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout', 'must be positive');
    }
    if (maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024) {
      throw ArgumentError.value(
        maxResponseBytes,
        'maxResponseBytes',
        'must be between 1 KiB and 16 MiB',
      );
    }
    final context = SecurityContext(withTrustedRoots: true)
      ..setTrustedCertificatesBytes(Uint8List.fromList(caPem))
      ..useCertificateChainBytes(Uint8List.fromList(certificatePem))
      ..usePrivateKeyBytes(Uint8List.fromList(privateKeyPem));
    final client = HttpClient(context: context);
    client
      ..connectionTimeout = timeout < const Duration(seconds: 10)
          ? timeout
          : const Duration(seconds: 10)
      ..idleTimeout = timeout
      ..maxConnectionsPerHost = 4;
    return client;
  }

  static String createNonce() {
    final source = Random.secure();
    final bytes = List<int>.generate(32, (_) => source.nextInt(256));
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  Future<KingGatewayResponse> health() => _get('/v1/health');

  Future<KingGatewayResponse> status() => _get('/v1/status');

  Future<KingGatewayResponse> validateConfig(Map<String, dynamic> config) =>
      _postConfig('/v1/config/validate', config);

  Future<KingGatewayResponse> applyConfig(Map<String, dynamic> config) =>
      _postConfig('/v1/config/apply', config);

  Future<KingGatewayResponse> _get(String path) =>
      _send('GET', path, stateChanging: false);

  Future<KingGatewayResponse> _postConfig(
    String path,
    Map<String, dynamic> config,
  ) {
    if (config.isEmpty) {
      throw ArgumentError.value(config, 'config', 'must not be empty');
    }
    return _send('POST', path, stateChanging: true, payload: {'config': config});
  }

  Future<KingGatewayResponse> _send(
    String method,
    String path, {
    required bool stateChanging,
    Map<String, dynamic>? payload,
  }) async {
    if (_closed) {
      throw const KingGatewayException('client is closed');
    }
    final uri = _baseUri.replace(
      path: path,
      query: null,
      fragment: null,
    );
    try {
      final request = await _httpClient.openUrl(method, uri).timeout(timeout);
      request.headers
        ..set(HttpHeaders.acceptHeader, 'application/json')
        ..set(HttpHeaders.cacheControlHeader, 'no-store');
      if (payload != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(payload));
      }
      if (stateChanging) {
        request.headers
          ..set('X-King-Timestamp',
              (DateTime.now().millisecondsSinceEpoch ~/ 1000).toString())
          ..set('X-King-Nonce', createNonce());
      }
      final response = await request.close().timeout(timeout);
      final bytes = await response.fold<List<int>>(
        <int>[],
        (buffer, chunk) {
          if (buffer.length + chunk.length > maxResponseBytes) {
            throw const KingGatewayException(
              'gateway response exceeds size limit',
            );
          }
          buffer.addAll(chunk);
          return buffer;
        },
      ).timeout(timeout);
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is! Map<String, dynamic>) {
        throw const KingGatewayException('gateway returned a non-object JSON response');
      }
      final result = KingGatewayResponse(
        statusCode: response.statusCode,
        body: decoded,
      );
      if (!result.isSuccess) {
        throw KingGatewayException(
          decoded['error']?.toString() ?? 'gateway rejected the request',
          statusCode: response.statusCode,
          details: decoded,
        );
      }
      return result;
    } on KingGatewayException {
      rethrow;
    } on TimeoutException {
      throw const KingGatewayException('gateway request timed out');
    } on FormatException {
      throw const KingGatewayException('gateway returned invalid JSON');
    } on SocketException catch (error) {
      throw KingGatewayException('gateway connection failed: ${error.message}');
    } on HandshakeException catch (error) {
      throw KingGatewayException('gateway TLS/mTLS handshake failed: ${error.message}');
    } on HttpException catch (error) {
      throw KingGatewayException('gateway HTTP transport failed: ${error.message}');
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _httpClient.close(force: true);
  }
}
