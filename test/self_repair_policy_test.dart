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

  group('Core-drop recovery signal', () {
    const reason = 'هسته/اندروید اتصال را قطع کرد';

    test('activates only while VPN is requested and actually disconnected', () {
      expect(isActionableCoreDrop(
        lastWhy: reason,
        wantVpn: true,
        connected: false,
        busy: false,
        switching: false,
      ), isTrue);
    });

    test('does not retrigger failover after a successful reconnection', () {
      expect(isActionableCoreDrop(
        lastWhy: reason,
        wantVpn: true,
        connected: true,
        busy: false,
        switching: false,
      ), isFalse);
    });

    test('does not start VPN recovery after user cancellation', () {
      expect(isActionableCoreDrop(
        lastWhy: reason,
        wantVpn: false,
        connected: false,
        busy: false,
        switching: false,
      ), isFalse);
    });

    test('does not compete with an active connect or switch operation', () {
      for (final state in [
        (busy: true, switching: false),
        (busy: false, switching: true),
      ]) {
        expect(isActionableCoreDrop(
          lastWhy: reason,
          wantVpn: true,
          connected: false,
          busy: state.busy,
          switching: state.switching,
        ), isFalse);
      }
    });

    test('ignores unrelated historical reasons', () {
      expect(isActionableCoreDrop(
        lastWhy: 'پینگ بد',
        wantVpn: true,
        connected: false,
        busy: false,
        switching: false,
      ), isFalse);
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
}
