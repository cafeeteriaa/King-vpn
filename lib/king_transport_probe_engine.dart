import 'dart:async';
import 'dart:io';
import 'king_dpi_observation_engine.dart';

/// A real, process-originated DNS/TCP/TLS probe. It reports observations only;
/// it never fabricates DPI, application-identity, or tunnel evidence.
abstract class KingTransportProbeAdapter {
  /// True only when this adapter guarantees the HTTP socket uses the supplied
  /// DNS answer. Legacy adapters remain usable but cannot claim address pinning.
  bool get supportsAddressPinnedHttp => false;

  Future<List<InternetAddress>> lookup(String host);
  Future<Duration> connectTcp(String host, int port, Duration timeout);

  /// Address-pinned variants ensure the TCP/TLS checks use an address from
  /// the DNS result already recorded by this probe. Defaults preserve existing
  /// adapter implementations; production IO overrides both methods.
  Future<Duration> connectTcpAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) => connectTcp(host, port, timeout);

  Future<KingTlsProbeResult> handshakeTls(
    String host,
    int port,
    Duration timeout,
  );

  Future<KingTlsProbeResult> handshakeTlsAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) => handshakeTls(host, port, timeout);
  Future<KingHttpProbeResult> requestHttp(
    Uri uri,
    Duration timeout,
    int maxResponseBytes,
  );

  /// Optional address-pinned HTTP request. Legacy adapters remain compatible;
  /// the production IO adapter overrides this to keep HTTP on the IP already
  /// selected by the DNS/TCP/TLS stages.
  Future<KingHttpProbeResult> requestHttpAddress(
    Uri uri,
    InternetAddress address,
    Duration timeout,
    int maxResponseBytes,
  ) => requestHttp(uri, timeout, maxResponseBytes);
}

class KingTlsProbeResult {
  final Duration elapsed;
  final String? negotiatedProtocol;

  const KingTlsProbeResult({
    required this.elapsed,
    this.negotiatedProtocol,
  });
}

class KingHttpProbeResult {
  final int statusCode;
  final int bytesReceived;
  final Duration elapsed;
  final String? protocolVersion;
  /// Actual peer address reported by dart:io, when the connection is exposed.
  final String? remoteAddress;

  const KingHttpProbeResult({
    required this.statusCode,
    required this.bytesReceived,
    required this.elapsed,
    required this.protocolVersion,
    this.remoteAddress,
  });
}

class KingIoTransportProbeAdapter implements KingTransportProbeAdapter {
  @override
  bool get supportsAddressPinnedHttp => true;

  @override
  Future<KingHttpProbeResult> requestHttp(
    Uri uri,
    Duration timeout,
    int maxResponseBytes,
  ) => _requestHttp(uri, null, timeout, maxResponseBytes);

  @override
  Future<KingHttpProbeResult> requestHttpAddress(
    Uri uri,
    InternetAddress address,
    Duration timeout,
    int maxResponseBytes,
  ) => _requestHttp(uri, address, timeout, maxResponseBytes);

  Future<KingHttpProbeResult> _requestHttp(
    Uri uri,
    InternetAddress? pinnedAddress,
    Duration timeout,
    int maxResponseBytes,
  ) async {
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..idleTimeout = timeout
      ..maxConnectionsPerHost = 1
      ..findProxy = (_) => 'DIRECT';
    if (pinnedAddress != null) {
      client.connectionFactory = (
        Uri requestUri,
        String? proxyHost,
        int? proxyPort,
      ) {
        if (proxyHost != null || proxyPort != null ||
            requestUri.scheme != 'https' ||
            requestUri.host != uri.host ||
            requestUri.port != uri.port) {
          throw const HttpException(
            'Pinned HTTP probe rejected an unexpected route or origin',
          );
        }
        // HttpClient still owns HTTPS TLS, SNI, and certificate validation;
        // only the underlying TCP destination is pinned to the DNS answer.
        return Socket.startConnect(pinnedAddress, requestUri.port);
      };
    }
    final watch = Stopwatch()..start();
    var bytes = 0;
    try {
      final request = await client.getUrl(uri).timeout(timeout);
      request.followRedirects = false;
      final response = await request.close().timeout(timeout);
      await for (final chunk in response.timeout(timeout)) {
        bytes += chunk.length;
        if (bytes > maxResponseBytes) {
          throw const HttpException('HTTP probe response exceeded byte limit');
        }
      }
      watch.stop();
      return KingHttpProbeResult(
        statusCode: response.statusCode,
        bytesReceived: bytes,
        elapsed: watch.elapsed,
        // dart:io HttpClientResponse does not expose the HTTP protocol version.
        // Keep this unknown instead of inferring it from headers or ALPN.
        protocolVersion: null,
        remoteAddress: response.connectionInfo?.remoteAddress.address,
      );
    } finally {
      client.close(force: true);
    }
  }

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

  @override
  Future<Duration> connectTcpAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async {
    final watch = Stopwatch()..start();
    final socket = await Socket.connect(address, port, timeout: timeout);
    watch.stop();
    socket.destroy();
    return watch.elapsed;
  }

  @override
  Future<KingTlsProbeResult> handshakeTlsAddress(
    String host, InternetAddress address, int port, Duration timeout,
  ) async {
    final watch = Stopwatch()..start();
    final raw = await Socket.connect(address, port, timeout: timeout);
    SecureSocket? secure;
    // Future.timeout at the caller does not cancel a TLS handshake. Keep an
    // adapter-owned deadline that closes the underlying socket, so a stalled
    // peer cannot retain a raw descriptor after the probe has timed out.
    final handshakeDeadline = Timer(timeout, raw.destroy);
    try {
      // TCP is pinned to the DNS answer, while TLS still uses the original
      // hostname for SNI and certificate hostname validation.
      secure = await SecureSocket.secure(
        raw,
        host: host,
        supportedProtocols: const <String>['h2', 'http/1.1'],
      );
      watch.stop();
      return KingTlsProbeResult(
        elapsed: watch.elapsed,
        negotiatedProtocol: secure.selectedProtocol,
      );
    } finally {
      handshakeDeadline.cancel();
      secure?.destroy();
      if (secure == null) raw.destroy();
    }
  }
}

class KingTransportProbeReport {
  final String host;
  final int port;
  final DateTime observedAt;
  final List<String> resolvedAddresses;
  final int attemptedAddressCount;
  final bool addressesTruncated;
  final String? selectedAddress;
  final Duration? dnsLatency;
  final Duration? tcpLatency;
  final Duration? tlsHandshakeLatency;
  final String? negotiatedAlpn;
  final String dnsStatus;
  final String tcpStatus;
  final String tlsStatus;
  final String? httpRequestedAddress;
  final String? httpTargetAddress;
  final bool httpAddressPinned;
  final int? httpStatusCode;
  final int? httpBytesReceived;
  final Duration? httpLatency;
  final double? httpThroughputMbps;
  final String httpStatus;
  final List<String> findings;

  const KingTransportProbeReport({
    required this.host,
    required this.port,
    required this.observedAt,
    required this.resolvedAddresses,
    required this.attemptedAddressCount,
    required this.addressesTruncated,
    required this.selectedAddress,
    required this.dnsLatency,
    required this.tcpLatency,
    required this.tlsHandshakeLatency,
    required this.negotiatedAlpn,
    required this.dnsStatus,
    required this.tcpStatus,
    required this.tlsStatus,
    required this.httpRequestedAddress,
    required this.httpTargetAddress,
    required this.httpAddressPinned,
    required this.httpStatusCode,
    required this.httpBytesReceived,
    required this.httpLatency,
    required this.httpThroughputMbps,
    required this.httpStatus,
    required this.findings,
  });

  bool get tcpReachable => tcpStatus == 'VERIFIED';
  bool get tlsReachable => tlsStatus == 'VERIFIED';

  Map<String, Object?> toJson() {
    final result = <String, Object?>{
      'engine': 'KING_TRANSPORT_PROBE_ENGINE',
      'host': host,
      'port': port,
      'observedAt': observedAt.toUtc().toIso8601String(),
      'resolvedAddresses': resolvedAddresses,
      'resolvedAddressCount': resolvedAddresses.length,
      'attemptedAddressCount': attemptedAddressCount,
      'addressesTruncated': addressesTruncated,
      'selectedAddress': selectedAddress,
      'dnsLatencyMs': dnsLatency?.inMicroseconds == null
          ? null : dnsLatency!.inMicroseconds / 1000.0,
      'tcpLatencyMs': tcpLatency?.inMicroseconds == null
          ? null : tcpLatency!.inMicroseconds / 1000.0,
      'tlsHandshakeLatencyMs': tlsHandshakeLatency?.inMicroseconds == null
          ? null : tlsHandshakeLatency!.inMicroseconds / 1000.0,
      'negotiatedAlpn': negotiatedAlpn,
      'dnsStatus': dnsStatus,
      'tcpStatus': tcpStatus,
      'tlsStatus': tlsStatus,
      'httpRequestedAddress': httpRequestedAddress,
      'httpTargetAddress': httpTargetAddress,
      'httpAddressPinned': httpAddressPinned,
      'httpStatusCode': httpStatusCode,
      'httpBytesReceived': httpBytesReceived,
      'httpLatencyMs': httpLatency?.inMicroseconds == null
          ? null : httpLatency!.inMicroseconds / 1000.0,
      'httpThroughputMbps': httpThroughputMbps,
      'httpStatus': httpStatus,
      'componentEvidence': <Map<String, Object?>>[
        <String, Object?>{
          'id': 31, 'name': 'TCP Reachability', 'status': tcpStatus,
        },
        <String, Object?>{
          'id': 68, 'name': 'DNS Latency', 'status': dnsStatus,
          'measured': dnsLatency != null,
        },
        <String, Object?>{
          'id': 69, 'name': 'DNS Availability', 'status': dnsStatus,
        },
        <String, Object?>{
          'id': 92, 'name': 'TLS Handshake', 'status': tlsStatus,
        },
        <String, Object?>{
          'id': 93, 'name': 'Handshake Timing', 'status': tlsStatus,
          'measured': tlsHandshakeLatency != null,
        },
        <String, Object?>{
          'id': 34, 'name': 'HTTP', 'status': httpStatus,
          'measured': httpStatusCode != null,
        },
      ],
      'findings': findings,
      'evidenceScope':
          'Process-originated DNS/TCP/TLS reachability only; not proof of tunnel routing, DPI bypass, or application identity.',
    };
    result['dpiObservation'] = KingDpiObservationEngine.analyze(result);
    return result;
  }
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
        value.contains(RegExp(r'[\s/@?#]'))) {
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
    bool verifyHttp = true,
    int maxHttpResponseBytes = 1024 * 1024,
    Duration timeout = const Duration(seconds: 5),
    DateTime? now,
  }) async {
    final normalizedHost = host.trim();
    final observedAt = now ?? DateTime.now();
    if (!_validHost(normalizedHost) ||
        port < 1 || port > 65535 ||
        timeout <= Duration.zero ||
        timeout > const Duration(seconds: 30) ||
        maxHttpResponseBytes < 1 ||
        maxHttpResponseBytes > 4 * 1024 * 1024) {
      throw ArgumentError('Invalid host, port, or probe timeout.');
    }

    final findings = <String>[];
    final watch = Stopwatch()..start();
    // One aggregate budget bounds the entire multi-address attempt sequence.
    // Per-operation timeouts alone can multiply into an unbounded total when
    // DNS returns many dead IPv4/IPv6 endpoints.
    final totalBudget = timeout * 3;
    Duration remainingBudget() {
      final left = totalBudget - watch.elapsed;
      return left > Duration.zero ? left : Duration.zero;
    }
    var addresses = <InternetAddress>[];
    var attemptedAddressCount = 0;
    Duration? dnsLatency;
    String? selectedAddress;
    InternetAddress? selectedIp;
    Duration? tcpLatency;
    Duration? tlsLatency;
    String? alpn;
    String? httpRequestedAddress;
    String? httpTargetAddress;
    var httpAddressPinned = false;
    int? httpCode;
    int? httpBytes;
    Duration? httpLatency;
    double? httpMbps;
    var httpStatus = skipped;
    var dnsStatus = failed;
    var tcpStatus = skipped;
    var tlsStatus = skipped;

    try {
      final dnsWatch = Stopwatch()..start();
      addresses = await adapter.lookup(normalizedHost)
          .timeout(remainingBudget());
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
      final addressFailures = <String>[];
      final tcpSuccesses = <InternetAddress>[];
      var tlsSucceeded = false;
      for (final address in addresses.take(16)) {
        final budget = remainingBudget();
        if (budget <= Duration.zero) {
          addressFailures.add('Aggregate probe budget exhausted before remaining DNS answers');
          break;
        }
        // Count only an address whose TCP operation is actually started.
        // Incrementing before the budget check over-reported the next address
        // when the previous operation exhausted the shared deadline.
        attemptedAddressCount++;
        try {
          final latency = await adapter
              .connectTcpAddress(normalizedHost, address, port, budget)
              .timeout(remainingBudget());
          tcpSuccesses.add(address);
          tcpLatency ??= latency;
          tcpStatus = verified;
          if (!verifyTls) {
            selectedIp = address;
            selectedAddress = address.address;
            break;
          }
          try {
            final tls = await adapter
                .handshakeTlsAddress(normalizedHost, address, port, remainingBudget())
                .timeout(remainingBudget());
            tlsLatency = tls.elapsed;
            alpn = tls.negotiatedProtocol;
            tlsStatus = verified;
            tlsSucceeded = true;
            selectedIp = address;
            selectedAddress = address.address;
            break;
          } catch (error) {
            addressFailures.add(
              '${address.address}: TLS ${error.runtimeType}',
            );
            tlsStatus = failed;
          }
        } catch (error) {
          addressFailures.add(
            '${address.address}: TCP ${error.runtimeType}',
          );
        }
      }
      if (tcpSuccesses.isEmpty) {
        tcpStatus = failed;
        tlsStatus = verifyTls ? skipped : tlsStatus;
        findings.add(
          'TCP connect failed for all DNS answers: ${addressFailures.join('; ')}',
        );
      } else if (verifyTls && !tlsSucceeded) {
        tlsStatus = failed;
        findings.add(
          'TLS handshake failed for every TCP-reachable DNS answer: ${addressFailures.join('; ')}',
        );
      }
      if (verifyHttp && port == 443 && tlsStatus == verified) {
        try {
          final httpBudget = remainingBudget();
          if (httpBudget <= Duration.zero) {
            throw TimeoutException('Aggregate probe budget exhausted before HTTP measurement');
          }
          final httpAddress = selectedIp;
          if (httpAddress == null) {
            throw StateError('HTTP probe has no verified TLS-selected address');
          }
          httpRequestedAddress = httpAddress.address;
          final result = await adapter.requestHttpAddress(
            Uri.https(normalizedHost, '/'),
            httpAddress,
            httpBudget,
            maxHttpResponseBytes,
          ).timeout(remainingBudget());
          // Adapter output is a trust boundary: reject malformed measurements
          // before they can influence throughput scoring or evidence reports.
          if (result.statusCode < 100 || result.statusCode > 599 ||
              result.bytesReceived < 0 ||
              result.bytesReceived > maxHttpResponseBytes ||
              result.elapsed <= Duration.zero) {
            throw StateError('HTTP probe adapter returned invalid measurements');
          }
          final remoteAddress = result.remoteAddress;
          if (remoteAddress != null && remoteAddress != httpAddress.address) {
            throw StateError('HTTP peer address differs from the selected DNS answer');
          }
          if (adapter.supportsAddressPinnedHttp && remoteAddress == null) {
            throw StateError('Pinned HTTP adapter did not expose its connected peer address');
          }
          httpTargetAddress = adapter.supportsAddressPinnedHttp ? remoteAddress : null;
          httpAddressPinned = adapter.supportsAddressPinnedHttp &&
              remoteAddress == httpAddress.address;
          httpCode = result.statusCode;
          httpBytes = result.bytesReceived;
          httpLatency = result.elapsed;
          final seconds = result.elapsed.inMicroseconds / 1000000.0;
          if (seconds > 0) {
            httpMbps = result.bytesReceived * 8 / seconds / 1000000.0;
          }
          httpStatus = result.statusCode >= 200 && result.statusCode < 500
              ? verified
              : failed;
          if (httpStatus == failed) {
            findings.add('HTTP endpoint returned status code ${result.statusCode}');
          }
        } catch (error) {
          httpStatus = failed;
          findings.add('HTTP request failed: ${error.runtimeType}: $error');
        }
      }
    } else {
      findings.add('TCP and TLS probes skipped because DNS did not succeed');
    }

    watch.stop();
    if (watch.elapsed >= totalBudget) {
      findings.add('Aggregate probe time budget was exhausted; remaining checks were not attempted');
    }
    if (addresses.length > 16) {
      findings.add('DNS returned more than 16 addresses; only the first 16 were attempted');
    }

    return KingTransportProbeReport(
      host: normalizedHost,
      port: port,
      observedAt: observedAt,
      resolvedAddresses: List<String>.unmodifiable(
        addresses.map((address) => address.address),
      ),
      attemptedAddressCount: attemptedAddressCount,
      addressesTruncated: addresses.length > 16,
      selectedAddress: selectedAddress,
      dnsLatency: dnsLatency,
      tcpLatency: tcpLatency,
      tlsHandshakeLatency: tlsLatency,
      negotiatedAlpn: alpn,
      dnsStatus: dnsStatus,
      tcpStatus: tcpStatus,
      tlsStatus: tlsStatus,
      httpRequestedAddress: httpRequestedAddress,
      httpTargetAddress: httpTargetAddress,
      httpAddressPinned: httpAddressPinned,
      httpStatusCode: httpCode,
      httpBytesReceived: httpBytes,
      httpLatency: httpLatency,
      httpThroughputMbps: httpMbps,
      httpStatus: httpStatus,
      findings: List<String>.unmodifiable(findings),
    );
  }
}
