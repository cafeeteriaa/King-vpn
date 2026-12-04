import 'package:flutter_test/flutter_test.dart';
import '../lib/king_network_engines.dart';

void main() {
  group('KING VPN runtime core inventory', () {
    final catalog = KingNetworkEngineCatalog();

    test('only Xray is an integrated full-device VPN runtime', () {
      final integrated = catalog.all
          .where((engine) =>
              engine.role == KingEngineRole.fullDeviceVpn &&
              engine.state == KingIntegrationState.integrated)
          .toList();
      expect(integrated.map((engine) => engine.id), ['xray']);
    });

    test('Hysteria 2 is not confused with an executable runtime adapter', () {
      expect(catalog['hysteria2']!.state,
          KingIntegrationState.sourceAndLicenseReviewRequired);
      expect(catalog['hysteria2']!.role, KingEngineRole.fullDeviceVpn);
    });

    test('other standalone VPN cores remain explicitly non-integrated', () {
      for (final id in [
        'sing_box',
        'amneziawg',
        'openvpn',
        'shadowsocks',
        'openconnect',
        'wireguard',
      ]) {
        expect(catalog[id]!.state,
            isNot(KingIntegrationState.integrated),
            reason: '$id has no executable adapter in this source tree');
      }
      expect(catalog['nthlink']!.state,
          KingIntegrationState.sourceAndLicenseReviewRequired);
    });

    test('local DPI transports are not misclassified as VPN cores', () {
      for (final id in ['shroudly', 'byedpi', 'powertunnel']) {
        expect(catalog[id]!.role, KingEngineRole.localTransport);
        expect(catalog[id]!.state, KingIntegrationState.notAVpnEngine);
      }
    });
  });
}
