import 'package:flutter_test/flutter_test.dart';
import '../lib/king_network_engines.dart';

void main() {
  test('protocol registry contains the twelve supported protocol/transport descriptors', () {
    final catalog = KingProtocolRegistry();
    const approved = <String>{
      'xray', 'hysteria2', 'sing_box', 'nthlink', 'shroudly', 'byedpi',
      'powertunnel', 'amneziawg', 'openvpn', 'shadowsocks', 'openconnect',
      'wireguard',
    };
    expect(catalog.all.map((engine) => engine.id).toSet(), approved);
    expect(catalog.all, hasLength(12));
    expect(catalog['xray']!.state, KingProtocolStatus.integrated);
    for (final id in ['shroudly', 'byedpi', 'powertunnel']) {
      expect(catalog[id]!.role, KingProtocolRole.localTransport);
    }
  });

  test('protocol registry remains extensible and rejects duplicate IDs', () {
    final catalog = KingProtocolRegistry();
    catalog.register(const KingProtocolDescriptor(
      id: 'new_protocol',
      name: 'New protocol',
      role: KingProtocolRole.fullDeviceVpn,
      state: KingProtocolStatus.sourceAndLicenseReviewRequired,
      priority: 500,
      summary: 'Discovered extension',
    ));
    expect(catalog['new_protocol'], isNotNull);
    expect(
      () => catalog.register(const KingProtocolDescriptor(
        id: 'new_protocol',
        name: 'Duplicate',
        role: KingProtocolRole.fullDeviceVpn,
        state: KingProtocolStatus.sourceAndLicenseReviewRequired,
        priority: 501,
        summary: 'Duplicate ID',
      )),
      throwsArgumentError,
    );
  });

  test('only the existing Xray adapter is labeled integrated', () {
    final catalog = KingProtocolRegistry();
    expect(catalog['xray']!.state, KingProtocolStatus.integrated);
    for (final descriptor in catalog.all.where((item) => item.id != 'xray')) {
      expect(
        descriptor.state,
        isNot(KingProtocolStatus.integrated),
        reason: '${descriptor.id} has no completed native adapter yet',
      );
    }
  });
}
