import 'dart:async';
import 'dart:io';

/// Explicit, user-directed discovery. This engine never invents targets,
/// expands CIDRs, or scans an inferred subnet.
class KingManualDiscoveryTarget {
  const KingManualDiscoveryTarget({required this.host, required this.ports});
  final String host;
  final List<int> ports;
}

class KingManualPortObservation {
  const KingManualPortObservation({
    required this.host,
    required this.address,
    required this.port,
    required this.reachable,
    required this.elapsedMilliseconds,
    this.failure,
  });
  final String host;
  final String address;
  final int port;
  final bool reachable;
  final int elapsedMilliseconds;
  final String? failure;

  Map<String, Object?> toJson() => <String, Object?>{
    'host': host,
    'address': address,
    'port': port,
    'reachable': reachable,
    'elapsed_ms': elapsedMilliseconds,
    'failure': failure,
  };
}

class KingManualDiscoveryResult {
  const KingManualDiscoveryResult({
    required this.observations,
    required this.resolvedAddresses,
    required this.completedTargets,
    required this.cancelled,
  });
  final List<KingManualPortObservation> observations;
  final List<String> resolvedAddresses;
  final int completedTargets;
  final bool cancelled;

  int get reachablePorts => observations.where((item) => item.reachable).length;
}

typedef KingManualHostResolver = Future<List<InternetAddress>> Function(
  String host,
  Duration timeout,
);
typedef KingManualTcpProbe = Future<int?> Function(
  InternetAddress address,
  int port,
  Duration timeout,
);

/// Manual scanner for targets and ports explicitly supplied by the owner.
/// There is no built-in target/port count ceiling; callers may opt into their
/// own limits while the scanner retains per-probe timeouts and cancellation.
class KingManualDiscoveryEngine {
  const KingManualDiscoveryEngine({
    this.timeout = const Duration(seconds: 2),
    this.maxTargets,
    this.maxPortsPerTarget,
    this.resolve = _resolveHost,
    this.probe = _probeTcp,
  }) : assert(maxTargets == null || maxTargets > 0),
       assert(maxPortsPerTarget == null || maxPortsPerTarget > 0);

  final Duration timeout;
  final int? maxTargets;
  final int? maxPortsPerTarget;
  final KingManualHostResolver resolve;
  final KingManualTcpProbe probe;

  static Future<List<InternetAddress>> _resolveHost(
    String host,
    Duration timeout,
  ) async {
    return InternetAddress.lookup(host).timeout(timeout);
  }

  static Future<int?> _probeTcp(
    InternetAddress address,
    int port,
    Duration timeout,
  ) async {
    final watch = Stopwatch()..start();
    Socket? socket;
    try {
      socket = await Socket.connect(address, port, timeout: timeout);
      watch.stop();
      return watch.elapsedMilliseconds;
    } catch (_) {
      watch.stop();
      return null;
    } finally {
      socket?.destroy();
    }
  }

  static bool _validHost(String value) {
    final host = value.trim();
    if (host.isEmpty || host.length > 253 ||
        host.contains('/') || host.contains(' ') ||
        host.contains('@') || host.contains('://')) {
      return false;
    }
    if (InternetAddress.tryParse(host) != null) return true;
    final labels = host.split('.');
    if (labels.length < 2) return false;
    final labelPattern = RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$');
    return labels.every((label) => labelPattern.hasMatch(label));
  }

  Future<KingManualDiscoveryResult> scan({
    required List<KingManualDiscoveryTarget> targets,
    required bool authorizationConfirmed,
    bool Function()? isCancelled,
  }) async {
    if (!authorizationConfirmed) {
      throw StateError('Explicit authorization is required for manual discovery');
    }
    if (targets.isEmpty || (maxTargets != null && targets.length > maxTargets!)) {
      throw ArgumentError(
        'Target list is empty or exceeds the caller-configured limit '
        '${maxTargets ?? 'none'}',
      );
    }

    final normalized = <String, List<int>>{};
    for (final target in targets) {
      final host = target.host.trim().toLowerCase();
      if (!_validHost(host)) throw ArgumentError('Invalid explicit target: ${target.host}');
      if (target.ports.isEmpty ||
          (maxPortsPerTarget != null && target.ports.length > maxPortsPerTarget!)) {
        throw ArgumentError(
          'Port list is empty or exceeds the caller-configured limit '
          '${maxPortsPerTarget ?? 'none'}',
        );
      }
      final ports = target.ports.toSet().toList()..sort();
      if (ports.any((port) => port < 1 || port > 65535)) {
        throw ArgumentError('Ports must be in the range 1..65535');
      }
      normalized.putIfAbsent(host, () => <int>{}.toList())
        ..addAll(ports);
    }

    final observations = <KingManualPortObservation>[];
    final resolved = <String>{};
    var completed = 0;
    for (final entry in normalized.entries) {
      if (isCancelled?.call() == true) {
        return KingManualDiscoveryResult(
          observations: List.unmodifiable(observations),
          resolvedAddresses: List.unmodifiable(resolved),
          completedTargets: completed,
          cancelled: true,
        );
      }
      List<InternetAddress> addresses;
      try {
        addresses = await resolve(entry.key, timeout);
      } catch (_) {
        completed++;
        continue;
      }
      final uniqueAddresses = addresses
          .where((address) => address.type == InternetAddressType.IPv4 ||
              address.type == InternetAddressType.IPv6)
          .toSet()
          .toList(growable: false);
      for (final address in uniqueAddresses) {
        resolved.add(address.address);
        for (final port in entry.value.toSet().toList()..sort()) {
          if (isCancelled?.call() == true) {
            return KingManualDiscoveryResult(
              observations: List.unmodifiable(observations),
              resolvedAddresses: List.unmodifiable(resolved),
              completedTargets: completed,
              cancelled: true,
            );
          }
          final elapsed = await probe(address, port, timeout);
          observations.add(KingManualPortObservation(
            host: entry.key,
            address: address.address,
            port: port,
            reachable: elapsed != null,
            elapsedMilliseconds: elapsed ?? 0,
            failure: elapsed == null ? 'tcp_connect_failed_or_timed_out' : null,
          ));
        }
      }
      completed++;
    }
    return KingManualDiscoveryResult(
      observations: List.unmodifiable(observations),
      resolvedAddresses: List.unmodifiable(resolved),
      completedTargets: completed,
      cancelled: false,
    );
  }
}
