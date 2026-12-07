import 'dart:async';
import 'dart:io';

/// A real, process-originated DNS/TCP/TLS probe. It reports observations only;
/// it never fabricates DPI, application-identity, or tunnel evidence.
abstract class KingTransportProbeAdapter {
  Future<List<InternetAddress>> lookup(String host);
  Future<Duration> connectTcp(String host, int port, Duration timeout);
  Future<KingTlsProbeResult> handshakeTls(
    String host,
    int port,
    Duration timeout,
  );
}

class KingTlsProbeResult {
  final Duration elapsed;
  final String? negotiatedProtocol;

  const KingTlsProbeResult({
    required this.elapsed,
    this.negotiatedProtocol,
  });
}

class KingIoTransportProbeAdapter implements KingTransportProbeAdapter {
  @override
  Future<List<InternetAddress>> lookup(String host) =>
      InternetAddress.lookup(host);

  @override
  Future<Duration> connectTcp(
    String host,
    int port,
    Duration timeout,
  ) async {
    final watch = Stopwatch()..start();
    final socket = await Socket.connect(host, port, timeout: timeout);
    watch.stop();
    socket.destroy();
    return watch.elapsed;
  }

  @override
  Future<KingTlsProbeResult> handshakeTls(
    String host,
    int port,
    Duration timeout,
  ) async {
    final watch = Stopwatch()..start();
    // Certificate validation remains enabled. No permissive certificate
    // callback is installed, so an invalid peer certificate fails the probe.
    final socket = await SecureSocket.connect(
      host,
      port,
      timeout: timeout,
      supportedProtocols: const <String>['h2', 'http/1.1'],
    );
    watch.stop();
    final result = KingTlsProbeResult(
      elapsed: watch.elapsed,
      negotiatedProtocol: socket.selectedProtocol,
    );
    socket.destroy();
    return result;
  }
}

class KingTransportProbeReport {
  final String host;
  final int port;
  final DateTime observedAt;
  final List<String> resolvedAddresses;
  final Duration? dnsLatency;
  final Duration? tcpLatency;
  final Duration? tlsHandshakeLatency;
  final String? negotiatedAlpn;
  final String dnsStatus;
  final String tcpStatus;
  final String tlsStatus;
  final List<String> findings;

  const KingTransportProbeReport({
    required this.host,
    required this.port,
    required this.observedAt,
    required this.resolvedAddresses,
    required this.dnsLatency,
    required this.tcpLatency,
    required this.tlsHandshakeLatency,
    required this.negotiatedAlpn,
    required this.dnsStatus,
    required this.tcpStatus,
    required this.tlsStatus,
    required this.findings,
  });

  bool get tcpReachable => tcpStatus == 'VERIFIED';
  bool get tlsReachable => tlsStatus == 'VERIFIED';

  Map<String, Object?> toJson() => <String, Object?>{
    'engine': 'KING_TRANSPORT_PROBE_ENGINE',
    'host': host,
    'port': port,
    'observedAt': observedAt.toUtc().toIso8601String(),
    'resolvedAddresses': resolvedAddresses,
    'dnsLatencyMs': dnsLatency?.inMicroseconds / 1000.0,
    'tcpLatencyMs': tcpLatency?.inMicroseconds / 1000.0,
    'tlsHandshakeLatencyMs':
        tlsHandshakeLatency?.inMicroseconds / 1000.0,
    'negotiatedAlpn': negotiatedAlpn,
    'dnsStatus': dnsStatus,
    'tcpStatus': tcpStatus,
    'tlsStatus': tlsStatus,
    'componentEvidence': <Map<String, Object?>>[
      <String, Object?>{'id': 31, 'name': 'TCP Reachability', 'status': tcpStatus},
      <String, Object?>{'id': 68, 'name': 'DNS Latency', 'status': dnsStatus, 'measured': dnsLatency != null},
      <String, Object?>{'id': 69, 'name': 'DNS Availability', 'status': dnsStatus},
      <String, Object?>{'id': 92, 'name': 'TLS Handshake', 'status': tlsStatus},
      <String, Object?>{'id': 93, 'name': 'Handshake Timing', 'status': tlsStatus, 'measured': tlsHandshakeLatency != null},
    ],
    'findings': findings,
    'evidenceScope':
        'Process-originated DNS/TCP/TLS reachability only; not proof of tunnel routing, DPI bypass, or application identity.',
  };
}

/// Collects bounded, repeatable network observations for Smart Pilot,
/// diagnostics, and transport compatibility decisions.
class KingTransportProbeEngine {
  final KingTransportProbeAdapter adapter;

  KingTransportProbeEngine({
    KingTransportProbeAdapter? adapter,
  }) : adapter = adapter ?? KingIoTransportProbeAdapter();

  static const String verified = 'VERIFIED';
  static const String failed = 'FAILED';
  static const String skipped = 'SKIPPED';

  static bool _validHost(String host) {
    final value = host.trim();
    if (value.isEmpty || value.length > 253 ||
        value.contains(RegExp(r'[\\s/@?#]'))) {
      return false;
    }
    if (InternetAddress.tryParse(value) != null) return true;
    return value.split('.').every((label) =>
        label.isNotEmpty &&
        label.length <= 63 &&
        RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$')
            .hasMatch(label));
  }

  Future<KingTransportProbeReport> probe({
    required String host,
    required int port,
    bool verifyTls = true,
    Duration timeout = const Duration(seconds: 5),
    DateTime? now,
  }) async {
    final normalizedHost = host.trim();
    final observedAt = now ?? DateTime.now();
    if (!_validHost(normalizedHost) ||
        port < 1 || port > 65535 ||
        timeout <= Duration.zero ||
        timeout > const Duration(seconds: 30)) {
      throw ArgumentError('Invalid host, port, or probe timeout.');
    }

    final findings = <String>[];
    final watch = Stopwatch()..start();
    var addresses = <InternetAddress>[];
    Duration? dnsLatency;
    Duration? tcpLatency;
    Duration? tlsLatency;
    String? alpn;
    var dnsStatus = failed;
    var tcpStatus = skipped;
    var tlsStatus = skipped;

    try {
      final dnsWatch = Stopwatch()..start();
      addresses = await adapter.lookup(normalizedHost).timeout(timeout);
      dnsWatch.stop();
      dnsLatency = dnsWatch.elapsed;
      if (addresses.isEmpty) {
        throw const SocketException('DNS returned no addresses');
      }
      dnsStatus = verified;
    } catch (error) {
      findings.add('DNS lookup failed: ${error.runtimeType}');
    }

    if (dnsStatus == verified) {
      try {
        tcpLatency = await adapter
            .connectTcp(normalizedHost, port, timeout)
            .timeout(timeout);
        tcpStatus = verified;
      } catch (error) {
        tcpStatus = failed;
        findings.add('TCP connect failed: ${error.runtimeType}');
      }

      if (verifyTls && tcpStatus == verified) {
        try {
          final tls = await adapter
              .handshakeTls(normalizedHost, port, timeout)
              .timeout(timeout);
          tlsLatency = tls.elapsed;
          alpn = tls.negotiatedProtocol;
          tlsStatus = verified;
        } catch (error) {
          tlsStatus = failed;
          findings.add('TLS handshake or certificate validation failed: ${error.runtimeType}');
        }
      }
    } else {
      findings.add('TCP and TLS probes skipped because DNS did not succeed');
    }

    watch.stop();
    if (watch.elapsed > timeout * 3) {
      findings.add('Probe exceeded the aggregate soft time budget');
    }

    return KingTransportProbeReport(
      host: normalizedHost,
      port: port,
      observedAt: observedAt,
      resolvedAddresses: List<String>.unmodifiable(
        addresses.map((address) => address.address),
      ),
      dnsLatency: dnsLatency,
      tcpLatency: tcpLatency,
      tlsHandshakeLatency: tlsLatency,
      negotiatedAlpn: alpn,
      dnsStatus: dnsStatus,
      tcpStatus: tcpStatus,
      tlsStatus: tlsStatus,
      findings: List<String>.unmodifiable(findings),
    );
  }
}
