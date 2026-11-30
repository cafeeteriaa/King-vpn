import 'package:flutter_test/flutter_test.dart';
import '../lib/self_repair_policy.dart';

void main() {
  group('Source patch path allowlist', () {
    test('accepts only lib, test and tools paths', () {
      for (final path in ['lib/a.dart', 'test/a_test.dart', 'tools/repair.py']) {
        expect(isAllowedSourcePatchPath(path), isTrue, reason: path);
      }
    });

    test('rejects repository metadata, dependencies and Android files', () {
      for (final path in [
        'README.md',
        '.github/workflows/build.yml',
        'pubspec.yaml',
        'android/app/src/main/kotlin/MainActivity.kt',
      ]) {
        expect(isAllowedSourcePatchPath(path), isFalse, reason: path);
      }
    });

    test('rejects traversal, dot segments, empty segments and backslashes', () {
      for (final path in [
        '../secret.dart',
        'lib/../secret.dart',
        'lib/./secret.dart',
        'lib//secret.dart',
        r'lib\..\secret.dart',
        '/lib/secret.dart',
      ]) {
        expect(isAllowedSourcePatchPath(path), isFalse, reason: path);
      }
    });
  });

  group('Source patch gate', () {
    PatchGateInput safeInput(List<String> paths) => PatchGateInput(
          signedByTrustedKey: true,
          testsPassed: true,
          staticAnalysisPassed: true,
          rollbackSnapshotExists: true,
          changedFiles: paths,
          diffLines: 10,
        );

    test('accepts a fully verified patch inside allowed roots', () {
      expect(
        validateSourcePatch(safeInput(['lib/a.dart', 'test/a_test.dart'])).status,
        PatchGateStatus.accepted,
      );
    });

    test('rejects an otherwise verified patch outside allowed roots', () {
      final result = validateSourcePatch(safeInput(['.github/workflows/build.yml']));
      expect(result.status, PatchGateStatus.rejected);
      expect(result.reasons.any((reason) => reason.contains('محدوده مجاز')), isTrue);
    });
  });
  group('Sensitive diagnostic redaction', () {
    test('redacts additional VPN protocol URIs, WireGuard keys and compact JWTs', () {
      final result = redactSensitiveDiagnostic(
        'shadowsocks://secret@node.example:443 '
        'hy2://password@node.example:443 '
        'awg://private-material '
        'openconnect://credential '
        'anytls://credential '
        'PrivateKey=wireguard-private-value '
        'PresharedKey=wireguard-shared-value '
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345678',
      );
      expect(result, isNot(contains('shadowsocks://')));
      expect(result, isNot(contains('hy2://')));
      expect(result, isNot(contains('awg://')));
      expect(result, isNot(contains('openconnect://')));
      expect(result, isNot(contains('anytls://')));
      expect(result, isNot(contains('wireguard-private-value')));
      expect(result, isNot(contains('wireguard-shared-value')));
      expect(result, isNot(contains('eyJhbGciOiJIUzI1NiJ9')));
      expect(result, contains('[CONFIG_REDACTED]'));
      expect(result, contains('[JWT_REDACTED]'));
    });

    test('rejects empty source patches even when every other gate passes', () {
      final result = validateSourcePatch(
        const PatchGateInput(
          signedByTrustedKey: true,
          testsPassed: true,
          staticAnalysisPassed: true,
          rollbackSnapshotExists: true,
          changedFiles: <String>[],
          diffLines: 10,
        ),
      );
      expect(result.status, PatchGateStatus.rejected);
      expect(result.reasons, isNotEmpty);
    });

    test('redacts private key blocks and credentials in arbitrary URI schemes', () {
      final result = redactSensitiveDiagnostic(
        '''https://alice:secret@example.net/api
-----BEGIN PRIVATE KEY-----
private-material
-----END PRIVATE KEY-----''',
      );
      expect(result, isNot(contains('alice:secret')));
      expect(result, isNot(contains('private-material')));
      expect(result, contains('[PRIVATE_KEY_REDACTED]'));
    });
  });

}
