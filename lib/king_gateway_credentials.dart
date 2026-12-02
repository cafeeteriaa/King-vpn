import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Credentials for one owner-managed KING FRR gateway.
///
/// Private-key material is intentionally excluded from toString(), JSON
/// serialization and any export helper. Keep instances short-lived.
class KingGatewayCredentials {
  const KingGatewayCredentials({
    required this.baseUri,
    required this.trustedCaPem,
    required this.ownerCertificatePem,
    required this.ownerPrivateKeyPem,
  });

  final Uri baseUri;
  final String trustedCaPem;
  final String ownerCertificatePem;
  final String ownerPrivateKeyPem;

  List<int> get trustedCaBytes => utf8.encode(trustedCaPem);
  List<int> get ownerCertificateBytes => utf8.encode(ownerCertificatePem);
  List<int> get ownerPrivateKeyBytes => utf8.encode(ownerPrivateKeyPem);

  @override
  String toString() => 'KingGatewayCredentials(baseUri: $baseUri, '
      'credentialMaterial: [REDACTED])';
}

/// Secure, single-profile storage for the owner gateway mTLS identity.
///
/// Uses the platform secure-storage backend. No credential is written to
/// SharedPreferences, ordinary files, logs, backups or exported config.
class KingGatewayCredentialStore {
  KingGatewayCredentialStore({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  static const _prefix = 'king_gateway_owner_v1.';
  static const _uriKey = '${_prefix}base_uri';
  static const _caKey = '${_prefix}trusted_ca_pem';
  static const _certificateKey = '${_prefix}owner_certificate_pem';
  static const _privateKeyKey = '${_prefix}owner_private_key_pem';

  final FlutterSecureStorage _storage;

  static Uri _validateUri(Uri uri) {
    if (uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        (uri.path.isNotEmpty && uri.path != '/') ||
        uri.hasQuery ||
        uri.hasFragment) {
      throw ArgumentError.value(
        uri,
        'baseUri',
        'must be a root HTTPS URI without credentials, query or fragment',
      );
    }
    return uri;
  }

  static void _validatePem(String value, String label, List<String> markers) {
    if (value.trim().isEmpty ||
        !markers.every((marker) => value.contains(marker))) {
      throw ArgumentError.value(
        value,
        label,
        'does not contain expected PEM markers',
      );
    }
  }

  static void _validateValues(List<String?> values) {
    if (values.length != 4 || values.any((value) => value == null)) {
      throw StateError('Incomplete KING gateway credentials');
    }

    _validateUri(Uri.parse(values[0]!));
    _validatePem(values[1]!, 'trustedCaPem', const [
      '-----BEGIN CERTIFICATE-----',
      '-----END CERTIFICATE-----',
    ]);
    _validatePem(values[2]!, 'ownerCertificatePem', const [
      '-----BEGIN CERTIFICATE-----',
      '-----END CERTIFICATE-----',
    ]);
    _validatePem(values[3]!, 'ownerPrivateKeyPem', const [
      '-----BEGIN ',
      'PRIVATE KEY-----',
      '-----END ',
    ]);
  }

  /// Best-effort cleanup that never replaces the original validation or
  /// storage exception with a secondary delete failure.
  Future<void> _clearPreserving(Object error, StackTrace stackTrace) async {
    try {
      await clear();
    } catch (_) {
      // Preserve the original failure. A later load will validate the slot
      // again and fail closed rather than returning partial credentials.
    }
    Error.throwWithStackTrace(error, stackTrace);
  }

  Future<void> save(KingGatewayCredentials credentials) async {
    final uri = _validateUri(credentials.baseUri);
    _validatePem(credentials.trustedCaPem, 'trustedCaPem', const [
      '-----BEGIN CERTIFICATE-----',
      '-----END CERTIFICATE-----',
    ]);
    _validatePem(credentials.ownerCertificatePem, 'ownerCertificatePem', const [
      '-----BEGIN CERTIFICATE-----',
      '-----END CERTIFICATE-----',
    ]);
    _validatePem(credentials.ownerPrivateKeyPem, 'ownerPrivateKeyPem', const [
      '-----BEGIN ',
      'PRIVATE KEY-----',
      '-----END ',
    ]);

    // Remove any incomplete previous slot first. If any write fails, clear
    // every key so a partially updated identity can never be loaded.
    await clear();
    try {
      await _storage.write(key: _uriKey, value: uri.toString());
      await _storage.write(key: _caKey, value: credentials.trustedCaPem);
      await _storage.write(
        key: _certificateKey,
        value: credentials.ownerCertificatePem,
      );
      await _storage.write(
        key: _privateKeyKey,
        value: credentials.ownerPrivateKeyPem,
      );
    } catch (error, stackTrace) {
      await _clearPreserving(error, stackTrace);
    }
  }

  Future<KingGatewayCredentials?> load() async {
    final values = await Future.wait<String?>([
      _storage.read(key: _uriKey),
      _storage.read(key: _caKey),
      _storage.read(key: _certificateKey),
      _storage.read(key: _privateKeyKey),
    ]);
    if (values.every((value) => value == null)) return null;

    try {
      _validateValues(values);
    } catch (error, stackTrace) {
      await _clearPreserving(error, stackTrace);
    }

    // _validateValues guarantees all four entries are present and valid.
    return KingGatewayCredentials(
      baseUri: Uri.parse(values[0]!),
      trustedCaPem: values[1]!,
      ownerCertificatePem: values[2]!,
      ownerPrivateKeyPem: values[3]!,
    );
  }

  Future<void> clear() async {
    await Future.wait<void>([
      _storage.delete(key: _uriKey),
      _storage.delete(key: _caKey),
      _storage.delete(key: _certificateKey),
      _storage.delete(key: _privateKeyKey),
    ]);
  }
}
