import 'package:flutter_test/flutter_test.dart';
import '../lib/king_protocol_adapters.dart';
import '../lib/king_six_protocol_scaffold.dart';
import '../lib/king_protocol_sources.dart';


class _CapabilityDriver implements KingProtocolNativeDriver, KingProtocolCapabilityDriver {
  _CapabilityDriver(this.capabilities);
  final Set<String> capabilities;

  @override
  Future<Set<String>> supportedCapabilities() async => capabilities;
  @override
  Future<bool> start(String configuration) async => true;
  @override
  Future<bool> verifyTunnelTraffic() async => true;
  @override
  Future<void> stop() async {}
}

void main() {
  test('protocol cores are adapters with no separate VPN lifecycle', () {
    expect(KingProtocolAdapterCatalog.validate(), isEmpty);
    expect(KingProtocolAdapterCatalog.all, hasLength(11));
    expect(
      KingProtocolAdapterCatalog.find(KingProtocolAdapterId.xray)?.readiness,
      KingAdapterReadiness.integrated,
    );
    expect(
      KingProtocolAdapterCatalog.selectable.map((item) => item.id),
      [KingProtocolAdapterId.xray],
    );

    for (final id in [
      KingProtocolAdapterId.hysteria2,
      KingProtocolAdapterId.singBox,
      KingProtocolAdapterId.shadowsocks,
      KingProtocolAdapterId.wireGuard,
      KingProtocolAdapterId.amneziaWg,
    ]) {
      expect(
        KingProtocolAdapterCatalog.find(id)?.readiness,
        KingAdapterReadiness.adapterRequired,
      );
    }

    expect(
      KingProtocolAdapterCatalog.find(KingProtocolAdapterId.wireGuard)?.kind,
      KingProtocolAdapterKind.fullTunnelCore,
    );
    expect(
      KingProtocolAdapterCatalog.isLocalOnly(KingProtocolAdapterId.byeDpi),
      isTrue,
    );
    expect(
      KingProtocolAdapterCatalog.isLocalOnly(KingProtocolAdapterId.xray),
      isFalse,
    );
  });

  test('adapter registry covers every declared identity exactly once', () {
    final ids = KingProtocolAdapterCatalog.all.map((entry) => entry.id).toSet();
    expect(ids, KingProtocolAdapterId.all);
    expect(KingProtocolAdapterCatalog.all, hasLength(KingProtocolAdapterId.all.length));
    expect(KingProtocolAdapterCatalog.validate(), isEmpty);
    final snapshot = KingProtocolAdapterCatalog.snapshot();
    expect(snapshot['adapterCount'], KingProtocolAdapterId.all.length);
    expect(snapshot['catalogValid'], isTrue);
  });

  test('six core adapters share canonical native runtime families and readiness', () {
    expect(
      KingProtocolAdapterCatalog.find(KingProtocolAdapterId.xray)?.runtimeFamily,
      'xray',
    );
    for (final id in [
      KingProtocolAdapterId.hysteria2,
      KingProtocolAdapterId.singBox,
      KingProtocolAdapterId.shadowsocks,
    ]) {
      expect(
        KingProtocolAdapterCatalog.find(id)?.runtimeFamily,
        'singBoxLibbox',
      );
    }
    for (final id in [
      KingProtocolAdapterId.wireGuard,
      KingProtocolAdapterId.amneziaWg,
    ]) {
      expect(
        KingProtocolAdapterCatalog.find(id)?.runtimeFamily,
        'amneziaWgGo',
      );
    }

    expect(KingProtocolAdapterCatalog.validate(), isEmpty);
    expect(
      KingProtocolAdapterCatalog.all
          .where((item) => item.selectable)
          .map((item) => item.id),
      [KingProtocolAdapterId.xray],
    );
    expect(
      KingProtocolAdapterCatalog.all.every(
        (item) => item.runtimeFamily.isNotEmpty,
      ),
      isTrue,
    );
  });

  test('all and only declared local transports are classified as local-only', () {
    expect(
      KingProtocolAdapterId.localTransportIds,
      {
        KingProtocolAdapterId.shroudly,
        KingProtocolAdapterId.byeDpi,
        KingProtocolAdapterId.powerTunnel,
      },
    );
    for (final id in KingProtocolAdapterId.localTransportIds) {
      expect(KingProtocolAdapterCatalog.isLocalOnly(id), isTrue);
      expect(
        KingProtocolAdapterCatalog.find(id)?.kind,
        KingProtocolAdapterKind.localProxyTransport,
      );
      expect(KingProtocolAdapterCatalog.find(id)?.selectable, isFalse);
    }
    for (final item in KingProtocolAdapterCatalog.all.where(
      (entry) => entry.kind == KingProtocolAdapterKind.localProxyTransport,
    )) {
      expect(KingProtocolAdapterId.localTransportIds.contains(item.id), isTrue);
    }
  });

  test('runtime capability negotiation never silently enables unsupported features', () async {
    final adapter = KingSixProtocolRuntimeAdapter(
      protocol: KingSixProtocol.xray,
      configuration: '{"outbounds":[]}',
      driver: _CapabilityDriver({'tls_fingerprint', 'fragmentation'}),
    );
    final result = await adapter.negotiateCapabilities(
      required: {'tls_fingerprint'},
      optional: {'fragmentation', 'ech', 'masque'},
    );
    expect(result.canProceed, isTrue);
    expect(result.accepted, {'tls_fingerprint', 'fragmentation'});
    expect(result.unavailableOptional, {'ech', 'masque'});
    expect(result.missingRequired, isEmpty);
  });

  test('missing required native capability blocks startup plan', () async {
    final adapter = KingSixProtocolRuntimeAdapter(
      protocol: KingSixProtocol.xray,
      configuration: '{"outbounds":[]}',
      driver: _CapabilityDriver({'fragmentation'}),
    );
    final result = await adapter.negotiateCapabilities(
      required: {'ech'},
      optional: {'fragmentation'},
    );
    expect(result.canProceed, isFalse);
    expect(result.missingRequired, {'ech'});
    expect(result.accepted, {'fragmentation'});
  });

  test('adapter without capability probe claims no optional features', () async {
    final adapter = KingSixProtocolRuntimeAdapter(
      protocol: KingSixProtocol.xray,
      configuration: '{"outbounds":[]}',
    );
    final result = await adapter.negotiateCapabilities(
      optional: {'tls_fingerprint', 'fragmentation'},
    );
    expect(result.canProceed, isTrue);
    expect(result.accepted, isEmpty);
    expect(result.unavailableOptional, {'tls_fingerprint', 'fragmentation'});
  });

  test('protocol feeds and parser are keyed by adapter', () {
    final feeds = KingProtocolServerSourceCatalog.forAdapter(
      KingProtocolAdapterId.xray,
    );
    expect(feeds, isNotEmpty);
    expect(
      feeds.every(
        (source) => source.adapterIds.contains(KingProtocolAdapterId.xray),
      ),
      isTrue,
    );

    final parsed = const KingServerPayloadParser().parse(
      adapterId: KingProtocolAdapterId.xray,
      payload:
          'vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls',
    );
    expect(parsed, isNotEmpty);
    expect(parsed.first.format, KingServerConfigFormat.xrayUri);
  });

  test('provider and local transports do not own full-tunnel lifecycle', () {
    expect(
      KingProtocolAdapterCatalog.find(KingProtocolAdapterId.nthLink)?.kind,
      KingProtocolAdapterKind.providerManaged,
    );
    for (final id in KingProtocolAdapterId.localTransportIds) {
      expect(
        KingProtocolAdapterCatalog.find(id)?.kind,
        KingProtocolAdapterKind.localProxyTransport,
      );
    }
  });
}
