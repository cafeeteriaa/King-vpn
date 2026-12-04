import 'dart:convert';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'king_gateway_client.dart';
import 'king_gateway_credentials.dart';

enum KingNetMelliGatewayState { skipped, applied, failed }

class KingNetMelliGatewayResult {
  const KingNetMelliGatewayResult({required this.state, required this.profile, this.runtimeVerified = false});
  final KingNetMelliGatewayState state;
  final String profile;
  final bool runtimeVerified;
  bool get applied => state == KingNetMelliGatewayState.applied;
}

class KingNetMelliGatewayConfigStore {
  KingNetMelliGatewayConfigStore({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();
  static const storageKey = 'king_net_melli_frr_config_v1';
  final FlutterSecureStorage _storage;

  static Map<String, dynamic> normalize(Map<String, dynamic> config) {
    final bgp = config['bgp'];
    final netMelli = config['net_melli'];
    if (bgp is! Map<String, dynamic> || netMelli is! Map<String, dynamic> || netMelli['enabled'] != true) {
      throw ArgumentError('Net Melli gateway config must include BGP and enabled net_melli objects');
    }
    final profile = netMelli['active_profile'];
    if (profile != null && profile != 'domestic' && profile != 'global') {
      throw ArgumentError('Net Melli active_profile must be domestic or global');
    }
    return jsonDecode(jsonEncode(config)) as Map<String, dynamic>;
  }

  Future<void> save(Map<String, dynamic> config) async {
    final normalized = normalize(config);
    await _storage.write(key: storageKey, value: jsonEncode(normalized));
  }

  Future<Map<String, dynamic>?> load() async {
    final raw = await _storage.read(key: storageKey);
    if (raw == null) return null;
    final decoded = jsonDecode(raw);
    if (decoded is! Map<String, dynamic>) throw const FormatException('Stored Net Melli gateway config is invalid');
    return normalize(decoded);
  }

  Future<void> clear() => _storage.delete(key: storageKey);
}

/// Applies Smart Pilot's domestic/global decision through the existing HTTPS/mTLS API.
class KingNetMelliGatewayCoordinator {
  KingNetMelliGatewayCoordinator({KingGatewayCredentialStore? credentials, KingNetMelliGatewayConfigStore? configs})
      : _credentials = credentials ?? KingGatewayCredentialStore(),
        _configs = configs ?? KingNetMelliGatewayConfigStore();

  static final instance = KingNetMelliGatewayCoordinator();
  final KingGatewayCredentialStore _credentials;
  final KingNetMelliGatewayConfigStore _configs;
  bool _applying = false;
  String? _lastAppliedProfile;
  DateTime? _lastAttemptAt;
  String? _lastAttemptProfile;

  /// Runtime is verified only when a live routing adjacency and bidirectional
  /// tunnel traffic evidence are both present. A successful config apply alone
  /// must not permanently suppress recovery retries.
  static bool hasVerifiedRuntimeEvidence(Object? value) {
    if (value is! Map) return false;
    final evidence = KingGatewayRuntimeEvidence.fromStatusBody({
      'frr': {'runtime_evidence': value},
    });
    // The coordinator must use the same strict parser as the status API:
    // recent timestamp, adjacency, bidirectional counters, interface and
    // target are all mandatory. A stale snapshot cannot latch a profile.
    return evidence.isFresh() &&
        evidence.runtimeAdjacencyVerified &&
        evidence.tunnelTrafficVerified;
  }

  static Map<String, dynamic> configForProfile(Map<String, dynamic> source, String profile) {
    if (profile != 'domestic' && profile != 'global') throw ArgumentError.value(profile, 'profile');
    final config = KingNetMelliGatewayConfigStore.normalize(source);
    final netMelli = Map<String, dynamic>.from(config['net_melli'] as Map<String, dynamic>);
    netMelli['active_profile'] = profile;
    config['net_melli'] = netMelli;
    return config;
  }

  Future<KingNetMelliGatewayResult> applyProfile(String profile) async {
    if (profile != 'domestic' && profile != 'global') throw ArgumentError.value(profile, 'profile');
    if (_applying || _lastAppliedProfile == profile ||
        (_lastAttemptProfile == profile &&
            _lastAttemptAt != null &&
            DateTime.now().difference(_lastAttemptAt!) < const Duration(seconds: 30))) {
      return KingNetMelliGatewayResult(state: KingNetMelliGatewayState.skipped, profile: profile);
    }
    _applying = true;
    _lastAttemptProfile = profile;
    _lastAttemptAt = DateTime.now();
    KingGatewayClient? client;
    try {
      final credentials = await _credentials.load();
      final template = await _configs.load();
      if (credentials == null || template == null) {
        return KingNetMelliGatewayResult(state: KingNetMelliGatewayState.skipped, profile: profile);
      }
      client = KingGatewayClient(
        baseUri: credentials.baseUri,
        trustedCaPem: credentials.trustedCaBytes,
        ownerCertificatePem: credentials.ownerCertificateBytes,
        ownerPrivateKeyPem: credentials.ownerPrivateKeyBytes,
      );
      await client.health();
      final config = configForProfile(template, profile);
      await client.validateConfig(config);
      await client.applyConfig(config);
      final status = await client.status();
      final frrStatus = status.body['frr'];
      final runtimeEvidence = frrStatus is Map<String, dynamic>
          ? frrStatus['runtime_evidence']
          : null;
      final verified = hasVerifiedRuntimeEvidence(runtimeEvidence);
      // Do not latch this profile as healthy when only the control-plane
      // config applied. Allow a later Smart Pilot pass to re-check/recover it.
      if (verified) _lastAppliedProfile = profile;
      return KingNetMelliGatewayResult(state: KingNetMelliGatewayState.applied, profile: profile, runtimeVerified: verified);
    } catch (_) {
      return KingNetMelliGatewayResult(state: KingNetMelliGatewayState.failed, profile: profile);
    } finally {
      client?.close();
      _applying = false;
    }
  }
}
