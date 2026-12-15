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
    test('redacts Basic authorization credentials without losing header context', () {
      const secret = 'dXNlcjpwYXNzd29yZA==';
      final result = redactSensitiveDiagnostic(
        'request failed\nAuthorization: Basic $secret\nretry scheduled',
      );
      expect(result, contains('Authorization: "[REDACTED]"'));
      expect(result, isNot(contains(secret)));
      expect(result, contains('retry scheduled'));
    });

    test('redacts the complete multi-field Digest authorization header', () {
      const diagnostic =
          'Proxy-Authorization: Digest username="alice", realm="edge", '
          'nonce="private-nonce", response="private-response"';
      final result = redactSensitiveDiagnostic(diagnostic);
      expect(result, 'Proxy-Authorization: "[REDACTED]"');
      expect(result, isNot(contains('private-nonce')));
      expect(result, isNot(contains('private-response')));
    });

    test('redacts proxy Bearer headers and structured proxy authorization values', () {
      const secret = 'eyJhbGciOiJIUzI1NiJ9.payload.signature';
      final header = redactSensitiveDiagnostic(
        'proxy-authorization: Bearer $secret',
      );
      final structured = redactSensitiveDiagnostic(
        '{"proxy_authorization":"Bearer $secret"}',
      );
      expect(header, contains('[REDACTED]'));
      expect(header, isNot(contains(secret)));
      expect(structured, contains('[REDACTED]'));
      expect(structured, isNot(contains(secret)));
    });

    test('keeps ordinary diagnostic text and existing secret-key redaction', () {
      final result = redactSensitiveDiagnostic(
        'connect timeout; api_key=private-key; retry=2',
      );
      expect(result, contains('connect timeout'));
      expect(result, contains('retry=2'));
      expect(result, isNot(contains('private-key')));
    });


    test('redacts less common authentication schemes and folded header continuations', () {
      const diagnostic =
          'Authorization: Negotiate opaque-credential\r\n'
          ' \tcontinued-sensitive-material\r\n'
          'request-id: safe-123';
      final result = redactSensitiveDiagnostic(diagnostic);
      expect(result, 'Authorization: "[REDACTED]"\r\nrequest-id: safe-123');
      expect(result, isNot(contains('opaque-credential')));
      expect(result, isNot(contains('continued-sensitive-material')));
    });

    test('redacts empty and unknown authorization schemes without changing following headers', () {
      final empty = redactSensitiveDiagnostic('Authorization:');
      final unknown = redactSensitiveDiagnostic(
        'Proxy-Authorization: NTLM TlRMTVNTUAABAAA\r\nX-Trace: visible',
      );
      expect(empty, 'Authorization:');
      expect(unknown, 'Proxy-Authorization: "[REDACTED]"\r\nX-Trace: visible');
      expect(unknown, isNot(contains('TlRMTVNTUAABAAA')));
    });


    test('redacts complete Cookie and Set-Cookie headers, including multiple values and attributes', () {
      const diagnostic =
          'Cookie: sid=private-session; refresh=private-refresh\r\n'
          'Set-Cookie: session=private-cookie; HttpOnly; Secure\r\n'
          'X-Request-Id: trace-safe';
      final result = redactSensitiveDiagnostic(diagnostic);
      expect(
        result,
        'Cookie: "[REDACTED]"\r\n'
        'Set-Cookie: "[REDACTED]"\r\n'
        'X-Request-Id: trace-safe',
      );
      expect(result, isNot(contains('private-session')));
      expect(result, isNot(contains('private-refresh')));
      expect(result, isNot(contains('private-cookie')));
    });

    test('redacts explicit API key headers without consuming adjacent diagnostics', () {
      const diagnostic =
          'X-API-Key: private-api-key\r\n'
          'X-Auth-Token: private-auth-token\r\n'
          'X-Request-Id: request-safe';
      final result = redactSensitiveDiagnostic(diagnostic);
      expect(
        result,
        'X-API-Key: "[REDACTED]"\r\n'
        'X-Auth-Token: "[REDACTED]"\r\n'
        'X-Request-Id: request-safe',
      );
      expect(result, isNot(contains('private-api-key')));
      expect(result, isNot(contains('private-auth-token')));
    });
  });
}
