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

  /// Null for non-status responses; missing evidence is never inferred.
  KingGatewayRuntimeEvidence? get runtimeEvidence =>
      body.containsKey('frr')
          ? KingGatewayRuntimeEvidence.fromStatusBody(body)
          : null;
}

/// Parsed, evidence-backed BGP/OSPF/BFD and tunnel data-plane state.
/// Missing or malformed evidence remains false/zero; it is never promoted
/// to verified merely because the gateway endpoint returned HTTP 200.
class KingGatewayRuntimeEvidence {
  const KingGatewayRuntimeEvidence({
    required this.runtimeAdjacencyVerified,
    required this.tunnelTrafficVerified,
    required this.bfdSessionsObserved,
    required this.bfdSessionsUp,
    required this.bgpEstablishedPeers,
    required this.ospfV2FullNeighbors,
    required this.ospfV3FullNeighbors,
    required this.routingAdjacenciesObserved,
    required this.bfdRoutingPeerMatches,
    required this.matchedPeerAddresses,
    required this.tunnelInterface,
    required this.probeTarget,
    required this.txBytesDelta,
    required this.rxBytesDelta,
    required this.probeReason,
    required this.capturedAt,
  });

  final bool runtimeAdjacencyVerified;
  final bool tunnelTrafficVerified;
  final int bfdSessionsObserved;
  final int bfdSessionsUp;
  final int bgpEstablishedPeers;
  final int ospfV2FullNeighbors;
  final int ospfV3FullNeighbors;
  final int routingAdjacenciesObserved;
  final int bfdRoutingPeerMatches;
  final List<String> matchedPeerAddresses;
  final String? tunnelInterface;
  final String? probeTarget;
  final int txBytesDelta;
  final int rxBytesDelta;
  final String? probeReason;
  final DateTime? capturedAt;

  /// True only when the gateway supplied a parseable, recent snapshot time.
  /// Missing, stale, or implausibly future-dated evidence fails closed.
  bool isFresh({
    DateTime? now,
    Duration maxAge = const Duration(seconds: 30),
    Duration allowedFutureSkew = const Duration(seconds: 5),
  }) {
    final timestamp = capturedAt;
    if (timestamp == null || maxAge < Duration.zero ||
        allowedFutureSkew < Duration.zero) {
      return false;
    }
    final age = (now ?? DateTime.now().toUtc()).toUtc().difference(timestamp);
    return age <= maxAge && age >= -allowedFutureSkew;
  }

  static int _count(Map<String, dynamic> value, String key) {
    final raw = value[key];
    if (raw is int && raw >= 0) return raw;
    if (raw is num && raw.isFinite && raw >= 0 && raw == raw.roundToDouble()) {
      return raw.toInt();
    }
    return 0;
  }

  static bool _flag(Map<String, dynamic> value, String key) =>
      value[key] == true;

  factory KingGatewayRuntimeEvidence.fromStatusBody(
    Map<String, dynamic> body,
  ) {
    final frr = body['frr'];
    final evidence = frr is Map ? frr['runtime_evidence'] : null;
    final runtime = evidence is Map
        ? Map<String, dynamic>.from(evidence)
        : <String, dynamic>{};
    final probeValue = runtime['tunnel_traffic_probe'];
    final probe = probeValue is Map
        ? Map<String, dynamic>.from(probeValue)
        : <String, dynamic>{};
    final peersValue = runtime['matched_peer_addresses'];
    final peers = peersValue is List
        ? peersValue.whereType<String>().where((peer) => peer.isNotEmpty).toList()
        : <String>[];
    return KingGatewayRuntimeEvidence(
      runtimeAdjacencyVerified: _flag(runtime, 'runtime_adjacency_verified'),
      // A gateway boolean alone is not enough: require the probe's own
      // success flag, bidirectional byte movement, and concrete interface /
      // target identity before exposing tunnel traffic as verified.
      tunnelTrafficVerified:
          _flag(runtime, 'tunnel_traffic_verified') &&
          _flag(probe, 'verified') &&
          _count(probe, 'tx_bytes_delta') > 0 &&
          _count(probe, 'rx_bytes_delta') > 0 &&
          probe['interface'] is String &&
          (probe['interface'] as String).trim().isNotEmpty &&
          probe['target'] is String &&
          (probe['target'] as String).trim().isNotEmpty,
      bfdSessionsObserved: _count(runtime, 'bfd_sessions_observed'),
      bfdSessionsUp: _count(runtime, 'bfd_sessions_up'),
      bgpEstablishedPeers: _count(runtime, 'bgp_established_peers'),
      ospfV2FullNeighbors: _count(runtime, 'ospf_v2_full_neighbors'),
      ospfV3FullNeighbors: _count(runtime, 'ospf_v3_full_neighbors'),
      routingAdjacenciesObserved: _count(runtime, 'routing_adjacencies_observed'),
      bfdRoutingPeerMatches: _count(runtime, 'bfd_routing_peer_matches'),
      matchedPeerAddresses: List.unmodifiable(peers),
      tunnelInterface: probe['interface'] is String ? probe['interface'] as String : null,
      probeTarget: probe['target'] is String ? probe['target'] as String : null,
      txBytesDelta: _count(probe, 'tx_bytes_delta'),
      rxBytesDelta: _count(probe, 'rx_bytes_delta'),
      probeReason: probe['reason'] is String ? probe['reason'] as String : null,
      capturedAt: runtime['captured_at'] is String
          ? DateTime.tryParse(runtime['captured_at'] as String)?.toUtc()
          : null,
    );
  }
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
  String? _gatewayInstanceId;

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
      final requestNonce = createNonce();
      request.headers
        ..set(HttpHeaders.acceptHeader, 'application/json')
        ..set(HttpHeaders.cacheControlHeader, 'no-store')
        ..set('X-King-Request-Nonce', requestNonce);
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
      if (response.statusCode >= 200 && response.statusCode < 300) {
        if (decoded['request_nonce'] != requestNonce) {
          throw const KingGatewayException(
            'gateway response is not bound to the active request',
          );
        }
        final instanceId = decoded['gateway_instance_id'];
        if (instanceId is! String ||
            !RegExp(r'^[A-Za-z0-9_-]{43}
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
).hasMatch(instanceId)) {
          throw const KingGatewayException(
            'gateway response has no valid process-session identity',
          );
        }
        final pinnedInstance = _gatewayInstanceId;
        if (pinnedInstance != null && pinnedInstance != instanceId) {
          throw const KingGatewayException(
            'gateway process session changed during the active transaction',
          );
        }
        _gatewayInstanceId ??= instanceId;
        if (path == '/v1/status') {
          final frr = decoded['frr'];
          final runtime = frr is Map ? frr['runtime_evidence'] : null;
          // A gateway may legitimately have no FRR telemetry configured.
          // Preserve the status response as unverified in that case; if it
          // supplies evidence, however, bind it to this exact request/session.
          if (runtime != null &&
              (runtime is! Map ||
                  runtime['request_nonce'] != requestNonce ||
                  runtime['gateway_instance_id'] != instanceId)) {
            throw const KingGatewayException(
              'runtime evidence is not bound to the active request and gateway session',
            );
          }
        }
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
