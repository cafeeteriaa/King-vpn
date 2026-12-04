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
