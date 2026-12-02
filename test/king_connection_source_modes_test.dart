import 'package:flutter_test/flutter_test.dart';
import '../lib/king_connection_source_modes.dart';
import '../lib/king_engine_sources.dart';
import '../lib/king_auto_switch.dart';

void main() {
  final selector = KingConnectionSourceSelector();

  group('KING four-mode connection source routing', () {
    test('mode order is Online, Offline, Personal Server, Personal Folder', () {
      expect(KingConnectionSourceSelector.modes, [
        KingConnectionSourceMode.online,
        KingConnectionSourceMode.offline,
        KingConnectionSourceMode.personalServer,
        KingConnectionSourceMode.personalFolderDiscovery,
      ]);
      expect(
        KingConnectionSourceMode.values.map((mode) => mode.displayOrder),
        [0, 1, 2, 3],
      );
    });

    test('online mode uses only the existing engine source catalog', () {
      final result = selector.select(
        mode: KingConnectionSourceMode.online,
        engineId: KingEngineId.hysteria2,
      );
      expect(result.onlineSources,
          KingEngineServerSourceCatalog.forEngine(KingEngineId.hysteria2));
      expect(result.profiles, isEmpty);
      expect(result.offlineImportKinds, isEmpty);
    });

    test('offline mode exposes import routes without making network requests', () {
      final result = selector.select(
        mode: KingConnectionSourceMode.offline,
        engineId: KingEngineId.xray,
      );
      expect(result.offlineImportKinds, contains(KingOfflineImportKind.xrayJson));
      expect(result.offlineImportKinds, isNot(contains(KingOfflineImportKind.openVpnOvpn)));
      expect(result.offlineImportKinds.length,
          lessThan(KingEngineServerSourceCatalog.offline.length));
      expect(result.onlineSources, isEmpty);
      expect(result.profiles, isEmpty);
    });

    test('offline import formats are scoped to WireGuard and AmneziaWG separately', () {
      final wireGuard = selector.select(
        mode: KingConnectionSourceMode.offline,
        engineId: KingEngineId.wireGuard,
      );
      final amnezia = selector.select(
        mode: KingConnectionSourceMode.offline,
        engineId: KingEngineId.amneziaWg,
      );
      expect(wireGuard.offlineImportKinds, contains(KingOfflineImportKind.wireGuardConf));
      expect(wireGuard.offlineImportKinds, isNot(contains(KingOfflineImportKind.amneziaWgConf)));
      expect(amnezia.offlineImportKinds, contains(KingOfflineImportKind.amneziaWgConf));
    });

    test('missing online catalog entry is reported without a fallback', () {
      final result = selector.select(
        mode: KingConnectionSourceMode.online,
        engineId: KingEngineId.amneziaWg,
      );
      expect(result.onlineSources, isEmpty);
      expect(result.failures, hasLength(1));
    });

    test('personal server parses only the selected existing engine format', () {
      final result = selector.select(
        mode: KingConnectionSourceMode.personalServer,
        engineId: KingEngineId.hysteria2,
        personalServer: 'hysteria2://secret@example.org:443#owner',
      );
      expect(result.profiles, hasLength(1));
      expect(result.profiles.single.sourceId, 'personal-server');
      expect(result.failures, isEmpty);
    });

    test('invalid personal server is reported, not silently redirected online', () {
      final result = selector.select(
        mode: KingConnectionSourceMode.personalServer,
        engineId: KingEngineId.hysteria2,
        personalServer: 'not-a-server',
      );
      expect(result.profiles, isEmpty);
      expect(result.onlineSources, isEmpty);
      expect(result.failures, hasLength(1));
    });

    test('personal folder discovers supported entries and exact-deduplicates', () {
      const entry = 'hysteria2://secret@example.org:443#owner';
      final result = selector.select(
        mode: KingConnectionSourceMode.personalFolderDiscovery,
        engineId: KingEngineId.hysteria2,
        personalFolderEntries: [entry, entry, 'invalid-entry'],
      );
      expect(result.profiles, hasLength(1));
      expect(result.profiles.single.sourceId, 'personal-folder-0');
      expect(result.failures, hasLength(1));
      expect(result.onlineSources, isEmpty);
    });

    test('engine ID list contains only the owner-approved existing cores', () {
      expect(KingConnectionEngineIds.ordered, [
        'xray', 'hysteria2', 'sing_box', 'shadowsocks',
        'wireguard', 'amneziawg', 'nthlink',
      ]);
    });
  });
}
