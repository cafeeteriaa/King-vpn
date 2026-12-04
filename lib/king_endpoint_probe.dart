import 'dart:async';
import 'dart:io';

/// A bounded TCP reachability probe for an explicitly supplied endpoint.
///
/// This measures DNS resolution + TCP connection establishment only. It does
/// not send application data and never claims TLS, CDN application health,
/// tunnel traversal, leak-free routing, or censorship-bypass verification.
class KingEndpointProbeResult {
  final String host;
  final int port;
  final bool reachable;
  final int? latencyMs;
  final String? resolvedAddress;
  final String? failureCode;
  final DateTime checkedAtUtc;
  final bool tunnelVerified;

  const KingEndpointProbeResult({
    required this.host,
    required this.port,
    required this.reachable,
    required this.checkedAtUtc,
    this.latencyMs,
    this.resolvedAddress,
    this.failureCode,
    this.tunnelVerified = false,
  });

  Map<String, dynamic> toJson() => {
    'host': host,
    'port': port,
    'reachable': reachable,
    'latencyMs': latencyMs,
    'resolvedAddress': resolvedAddress,
    'failureCode': failureCode,
    'checkedAtUtc': checkedAtUtc.toIso8601String(),
    'tunnelVerified': false,
    'evidenceType': 'TCP_CONNECT_ONLY',
  };
}

class KingEndpointProbe {
  const KingEndpointProbe._();

  static bool _validHost(String input) {
    final host = input.trim();
    if (host.isEmpty || host.length > 253 ||
        host.contains(RegExp(r'[\s/@?#]'))) return false;
    if (InternetAddress.tryParse(host) != null) return true;
    final labels = host.split('.');
    return labels.length >= 2 && labels.every((label) =>
        label.isNotEmpty && label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  /// Connects to [host]:[port] with a strict timeout and no payload exchange.
  /// Timeout is clamped to 250 ms..15 s to prevent unbounded work.
  static Future<KingEndpointProbeResult> probe({
    required String host,
    required int port,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final normalizedHost = host.trim();
    final now = DateTime.now().toUtc();
    if (!_validHost(normalizedHost) || port < 1 || port > 65535) {
      return KingEndpointProbeResult(
        host: normalizedHost,
        port: port,
        reachable: false,
        failureCode: 'INVALID_ENDPOINT',
        checkedAtUtc: now,
      );
    }
    final boundedTimeout = Duration(
      milliseconds: timeout.inMilliseconds.clamp(250, 15000).toInt(),
    );
    final stopwatch = Stopwatch()..start();
    Socket? socket;
    try {
      socket = await Socket.connect(
        normalizedHost,
        port,
        timeout: boundedTimeout,
      );
      stopwatch.stop();
      return KingEndpointProbeResult(
        host: normalizedHost,
        port: port,
        reachable: true,
        latencyMs: stopwatch.elapsedMilliseconds,
        resolvedAddress: socket.address.address,
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on TimeoutException {
      stopwatch.stop();
      return KingEndpointProbeResult(
        host: normalizedHost,
        port: port,
        reachable: false,
        latencyMs: stopwatch.elapsedMilliseconds,
        failureCode: 'CONNECT_TIMEOUT',
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on SocketException catch (error) {
      stopwatch.stop();
      return KingEndpointProbeResult(
        host: normalizedHost,
        port: port,
        reachable: false,
        latencyMs: stopwatch.elapsedMilliseconds,
        failureCode: error.osError?.errorCode.toString() ?? 'SOCKET_ERROR',
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } finally {
      socket?.destroy();
    }
  }
}

/// Result of a bounded DNS, TLS, or HTTP diagnostic. These checks report
/// endpoint behavior only; none is evidence that traffic traversed the VPN.
class KingEndpointDiagnosticResult {
  final String host;
  final int port;
  final String diagnostic;
  final bool successful;
  final int? latencyMs;
  final List<String> addresses;
  final int? httpStatus;
  final int? contentLength;
  final int? responseBytesRead;
  final String? requestMethod;
  final Map<String, String> responseHeaders;
  final int redirectCount;
  final String? failureCode;
  final DateTime checkedAtUtc;

  const KingEndpointDiagnosticResult({
    required this.host,
    required this.port,
    required this.diagnostic,
    required this.successful,
    required this.checkedAtUtc,
    this.latencyMs,
    this.addresses = const [],
    this.httpStatus,
    this.contentLength,
    this.responseBytesRead,
    this.requestMethod,
    this.responseHeaders = const {},
    this.redirectCount = 0,
    this.failureCode,
  });

  Map<String, dynamic> toJson() => {
    'host': host,
    'port': port,
    'diagnostic': diagnostic,
    'successful': successful,
    'latencyMs': latencyMs,
    'addresses': addresses,
    'httpStatus': httpStatus,
    'contentLength': contentLength,
    'responseBytesRead': responseBytesRead,
    'requestMethod': requestMethod,
    'responseHeaders': responseHeaders,
    'redirectCount': redirectCount,
    'failureCode': failureCode,
    'checkedAtUtc': checkedAtUtc.toIso8601String(),
    'tunnelVerified': false,
  };
}



/// Bounded repeated HTTP diagnostics. This is a request/response stability
/// check, not packet timing, traffic impersonation, or tunnel verification.
class KingHttpSequenceResult {
  final String host;
  final int port;
  final String method;
  final int requestsAttempted;
  final int successfulResponses;
  final int totalElapsedMs;
  final String? failureCode;
  final List<KingEndpointDiagnosticResult> responses;

  const KingHttpSequenceResult({
    required this.host,
    required this.port,
    required this.method,
    required this.requestsAttempted,
    required this.successfulResponses,
    required this.totalElapsedMs,
    required this.responses,
    this.failureCode,
  });

  Map<String, dynamic> toJson() => {
    'host': host,
    'port': port,
    'method': method,
    'requestsAttempted': requestsAttempted,
    'successfulResponses': successfulResponses,
    'totalElapsedMs': totalElapsedMs,
    'failureCode': failureCode,
    'responses': responses.map((item) => item.toJson()).toList(),
    'tunnelVerified': false,
    'evidenceType': 'BOUNDED_HTTP_REQUEST_SEQUENCE',
  };
}

/// Additional endpoint diagnostics. HTTP uses GET only, does not accept
/// caller-supplied identity headers, follows at most five redirects, and uses
/// the platform's normal TLS certificate validation.
class KingEndpointDiagnostics {
  const KingEndpointDiagnostics._();
  static Duration _bounded(Duration timeout) => Duration(
    milliseconds: timeout.inMilliseconds.clamp(250, 15000).toInt(),
  );

  static bool _valid(String host) {
    final value = host.trim();
    if (value == 'localhost') return true;
    if (InternetAddress.tryParse(value) != null) return true;
    if (value.isEmpty || value.length > 253 ||
        value.contains(RegExp(r'[\s/@?#]'))) return false;
    final labels = value.split('.');
    return labels.length >= 2 && labels.every((label) =>
      label.isNotEmpty && label.length <= 63 &&
      RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
          .hasMatch(label));
  }

  static Future<KingEndpointDiagnosticResult> resolve({
    required String host,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final value = host.trim();
    final started = Stopwatch()..start();
    final now = DateTime.now().toUtc();
    if (!_valid(value)) {
      return KingEndpointDiagnosticResult(
        host: value, port: 0, diagnostic: 'DNS_RESOLUTION',
        successful: false, failureCode: 'INVALID_HOST', checkedAtUtc: now,
      );
    }
    try {
      final result = await InternetAddress.lookup(value)
          .timeout(_bounded(timeout));
      started.stop();
      final addresses = result.map((item) => item.address).toSet().toList();
      return KingEndpointDiagnosticResult(
        host: value, port: 0, diagnostic: 'DNS_RESOLUTION',
        successful: addresses.isNotEmpty, latencyMs: started.elapsedMilliseconds,
        addresses: addresses, failureCode: addresses.isEmpty ? 'NO_ADDRESS' : null,
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on TimeoutException {
      started.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: 0, diagnostic: 'DNS_RESOLUTION',
        successful: false, latencyMs: started.elapsedMilliseconds,
        failureCode: 'DNS_TIMEOUT', checkedAtUtc: DateTime.now().toUtc(),
      );
    } on SocketException catch (error) {
      started.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: 0, diagnostic: 'DNS_RESOLUTION',
        successful: false, latencyMs: started.elapsedMilliseconds,
        failureCode: error.osError?.errorCode.toString() ?? 'DNS_ERROR',
        checkedAtUtc: DateTime.now().toUtc(),
      );
    }
  }

  static Future<KingEndpointDiagnosticResult> tlsHandshake({
    required String host,
    required int port,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final value = host.trim();
    final now = DateTime.now().toUtc();
    if (!_valid(value) || port < 1 || port > 65535) {
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: false, failureCode: 'INVALID_ENDPOINT', checkedAtUtc: now,
      );
    }
    final bounded = _bounded(timeout);
    final timer = Stopwatch()..start();
    Socket? raw;
    SecureSocket? secure;
    try {
      raw = await Socket.connect(value, port, timeout: bounded);
      secure = await SecureSocket.secure(raw, host: value).timeout(bounded);
      raw = null; // SecureSocket.secure takes ownership of the connected socket.
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: true, latencyMs: timer.elapsedMilliseconds,
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on TimeoutException {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: 'TLS_TIMEOUT', checkedAtUtc: DateTime.now().toUtc(),
      );
    } on HandshakeException {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: 'TLS_VALIDATION_FAILED', checkedAtUtc: DateTime.now().toUtc(),
      );
    } on TlsException {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: 'TLS_VALIDATION_FAILED', checkedAtUtc: DateTime.now().toUtc(),
      );
    } on SocketException catch (error) {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'TLS_HANDSHAKE',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: error.osError?.errorCode.toString() ?? 'SOCKET_ERROR',
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } finally {
      secure?.destroy();
      raw?.destroy();
    }
  }

  static Future<KingEndpointDiagnosticResult> httpRequest({
    required String host,
    required int port,
    String method = 'GET',
    bool secure = true,
    String path = '/',
    bool followRedirects = true,
    int maxResponseBytes = 65536,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final value = host.trim();
    final now = DateTime.now().toUtc();
    final normalizedMethod = method.toUpperCase();
    if (!_valid(value) || port < 1 || port > 65535 ||
        !const {'GET', 'HEAD', 'OPTIONS'}.contains(normalizedMethod) ||
        !path.startsWith('/') || path.startsWith('//') ||
        path.contains(RegExp(r'[\r\n\x00]'))) {
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'HTTP_${normalizedMethod}',
        successful: false, failureCode: 'INVALID_ENDPOINT',
        checkedAtUtc: now,
      );
    }
    final bounded = _bounded(timeout);
    final client = HttpClient()
      ..connectionTimeout = bounded
      ..idleTimeout = bounded
      ..maxConnectionsPerHost = 1;
    final timer = Stopwatch()..start();
    try {
      final scheme = secure ? 'https' : 'http';
      final uri = Uri(scheme: scheme, host: value, port: port, path: path);
      var currentUri = uri;
      var redirectCount = 0;
      late HttpClientResponse response;
      while (true) {
        final request = await client.openUrl(normalizedMethod, currentUri)
            .timeout(bounded);
        request.followRedirects = false;
        response = await request.close().timeout(bounded);
        final redirectStatus = const {301, 302, 303, 307, 308}
            .contains(response.statusCode);
        final location = response.headers.value(HttpHeaders.locationHeader);
        if (!followRedirects || !redirectStatus || location == null) break;
        if (redirectCount >= 5) {
          timer.stop();
          return KingEndpointDiagnosticResult(
            host: value, port: port, diagnostic: 'HTTP_' + normalizedMethod,
            successful: false, latencyMs: timer.elapsedMilliseconds,
            httpStatus: response.statusCode, redirectCount: redirectCount,
            requestMethod: normalizedMethod,
            failureCode: 'HTTP_REDIRECT_LIMIT',
            checkedAtUtc: DateTime.now().toUtc(),
          );
        }
        final nextUri = currentUri.resolve(location);
        if (nextUri.scheme != currentUri.scheme ||
            nextUri.host.toLowerCase() != currentUri.host.toLowerCase() ||
            nextUri.port != currentUri.port) {
          timer.stop();
          return KingEndpointDiagnosticResult(
            host: value, port: port, diagnostic: 'HTTP_' + normalizedMethod,
            successful: false, latencyMs: timer.elapsedMilliseconds,
            httpStatus: response.statusCode, redirectCount: redirectCount,
            requestMethod: normalizedMethod,
            failureCode: 'CROSS_ORIGIN_REDIRECT_BLOCKED',
            checkedAtUtc: DateTime.now().toUtc(),
          );
        }
        final discard = StreamIterator<List<int>>(response);
        await discard.cancel();
        redirectCount++;
        currentUri = nextUri;
      }
      final contentLength = response.contentLength >= 0
          ? response.contentLength : null;
      final safeHeaders = <String, String>{};
      for (final name in const [
        'content-type', 'content-length', 'cache-control',
        'connection', 'date', 'alt-svc', 'via',
      ]) {
        final value = response.headers.value(name);
        if (value != null) safeHeaders[name] = value;
      }
      var responseBytesRead = 0;
      final byteLimit = maxResponseBytes.clamp(0, 1048576).toInt();
      final iterator = StreamIterator<List<int>>(response);
      try {
        if (normalizedMethod != 'HEAD') {
          while (responseBytesRead < byteLimit &&
              await iterator.moveNext().timeout(bounded)) {
            final remaining = byteLimit - responseBytesRead;
            responseBytesRead += iterator.current.length < remaining
                ? iterator.current.length : remaining;
          }
        }
      } finally {
        await iterator.cancel();
      }
      timer.stop();
      final status = response.statusCode;
      final redirects = redirectCount;
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'HTTP_${normalizedMethod}',
        successful: status >= 200 && status < 400,
        latencyMs: timer.elapsedMilliseconds,
        httpStatus: status, contentLength: contentLength,
        responseBytesRead: responseBytesRead,
        requestMethod: normalizedMethod, responseHeaders: safeHeaders,
        redirectCount: redirects,
        failureCode: status >= 400 ? 'HTTP_STATUS_REJECTED' : null,
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on TimeoutException {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'HTTP_${normalizedMethod}',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: 'HTTP_TIMEOUT', checkedAtUtc: DateTime.now().toUtc(),
      );
    } on SocketException catch (error) {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'HTTP_${normalizedMethod}',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: error.osError?.errorCode.toString() ?? 'HTTP_SOCKET_ERROR',
        checkedAtUtc: DateTime.now().toUtc(),
      );
    } on HttpException {
      timer.stop();
      return KingEndpointDiagnosticResult(
        host: value, port: port, diagnostic: 'HTTP_${normalizedMethod}',
        successful: false, latencyMs: timer.elapsedMilliseconds,
        failureCode: 'HTTP_PROTOCOL_ERROR', checkedAtUtc: DateTime.now().toUtc(),
      );
    } finally {
      client.close(force: true);
    }
  }
  /// Runs a small, sequential HTTP request pattern for endpoint stability.
  /// Count, spacing and per-request timeout are deliberately bounded.
  static Future<KingHttpSequenceResult> httpSequence({
    required String host,
    required int port,
    String method = 'GET',
    int count = 3,
    Duration interval = const Duration(milliseconds: 200),
    bool secure = true,
    String path = '/',
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final normalizedMethod = method.toUpperCase();
    final started = Stopwatch()..start();
    final value = host.trim();
    if (!_valid(value) || port < 1 || port > 65535 ||
        !const {'GET', 'HEAD', 'OPTIONS'}.contains(normalizedMethod) ||
        count < 1 || count > 5 ||
        interval.isNegative || interval > const Duration(seconds: 1)) {
      return KingHttpSequenceResult(
        host: value, port: port, method: normalizedMethod,
        requestsAttempted: 0, successfulResponses: 0,
        totalElapsedMs: 0, responses: const [],
        failureCode: 'INVALID_SEQUENCE',
      );
    }
    final boundedTimeout = Duration(
      milliseconds: timeout.inMilliseconds.clamp(250, 5000).toInt(),
    );
    final responses = <KingEndpointDiagnosticResult>[];
    var successful = 0;
    for (var index = 0; index < count; index++) {
      final result = await httpRequest(
        host: value,
        port: port,
        method: normalizedMethod,
        secure: secure,
        path: path,
        timeout: boundedTimeout,
        maxResponseBytes: 16384,
      );
      responses.add(result);
      if (result.successful) successful++;
      if (index + 1 < count && interval > Duration.zero) {
        await Future<void>.delayed(interval);
      }
    }
    started.stop();
    return KingHttpSequenceResult(
      host: value, port: port, method: normalizedMethod,
      requestsAttempted: responses.length,
      successfulResponses: successful,
      totalElapsedMs: started.elapsedMilliseconds,
      responses: List.unmodifiable(responses),
      failureCode: successful == count ? null : 'PARTIAL_HTTP_SEQUENCE',
    );
  }

}
