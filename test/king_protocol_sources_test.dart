import 'dart:async';
import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_protocol_adapters.dart';
import 'package:king_vpn/king_protocol_sources.dart';
import 'package:king_vpn/king_proxy_sources.dart';
void main() {
  group('Protocol-aware server sources', () {
    test('retains fifty legacy feeds for Xray only', () {
      expect(KingProtocolServerSourceCatalog.xrayFeeds(), hasLength(50));
      expect(KingProxySourceCatalog.forXray(), hasLength(50));
      expect(KingProxySourceCatalog.online.map((s) => s.url).toSet(), hasLength(50));
      expect(identical(KingProxySourceCatalog.online, KingProxySourceCatalog.forXray()), isTrue);
    });

    test('uses only sources that declare compatible formats for each adapter', () {
      final hysteriaSources = KingProtocolServerSourceCatalog.forAdapter(
        KingProtocolAdapterId.hysteria2,
      );
      final shadowsocksSources = KingProtocolServerSourceCatalog.forAdapter(
        KingProtocolAdapterId.shadowsocks,
      );
      expect(hysteriaSources, hasLength(54));
      expect(shadowsocksSources, hasLength(54));
      expect(
        hysteriaSources.every((source) =>
            source.formats.contains(KingServerConfigFormat.hysteria2Uri)),
        isTrue,
      );
      expect(
        shadowsocksSources.every((source) =>
            source.formats.contains(KingServerConfigFormat.shadowsocksUri)),
        isTrue,
      );
      expect(KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.singBox), hasLength(10));
      expect(KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.amneziaWg), isEmpty);
      expect(KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.wireGuard), hasLength(1));
      expect(KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.openConnect), isEmpty);
    });

    test('exposes offline imports without limiting the number of imported profiles', () {
      expect(KingProtocolServerSourceCatalog.offline, containsAll([
        KingOfflineImportKind.androidDocumentPicker,
        KingOfflineImportKind.localFile,
        KingOfflineImportKind.clipboardText,
        KingOfflineImportKind.qrCode,
        KingOfflineImportKind.amneziaWgConf,
        KingOfflineImportKind.wireGuardConf,
        KingOfflineImportKind.openConnectUrl,
        KingOfflineImportKind.shadowsocksUri,
      ]));
    });

    test('identifies provider-managed and local-only adapters', () {
      expect(KingProtocolServerSourceCatalog.needsUserOrProviderServer(KingProtocolAdapterId.nthLink), isTrue);
      expect(KingProtocolServerSourceCatalog.isLocalOnly(KingProtocolAdapterId.shroudly), isTrue);
      expect(KingProtocolServerSourceCatalog.isLocalOnly(KingProtocolAdapterId.byeDpi), isTrue);
      expect(KingProtocolServerSourceCatalog.isLocalOnly(KingProtocolAdapterId.powerTunnel), isTrue);
    });
  });

  group('Server payload parser and refresh', () {
    final parser = KingServerPayloadParser();

    test('filters protocol-specific links and decodes Base64 feeds', () {
      final plain = parser.parse(
        adapterId: KingProtocolAdapterId.hysteria2,
        payload: 'hy2://token@example.org:443\\nvless://uuid@example.net:443',
      );
      expect(plain, hasLength(1));
      expect(plain.single.format, KingServerConfigFormat.hysteria2Uri);
      expect(parser.parse(adapterId: KingProtocolAdapterId.hysteria2,
          payload: '{"outbounds":[{"type":"hysteria2"}]}'), isEmpty);
      final encoded = base64Encode(utf8.encode('hysteria2://token@example.org:443'));
      expect(parser.parse(adapterId: KingProtocolAdapterId.hysteria2, payload: encoded), hasLength(1));
    });

    test('validates sing-box outbound endpoint fields instead of accepting type-only JSON', () {
      const invalid = '{"outbounds":[{"type":"hysteria2"}]}';
      const valid = '{"outbounds":[{"type":"hysteria2","server":"vpn.example.org","server_port":443}]}';
      expect(parser.parse(adapterId: KingProtocolAdapterId.singBox, payload: invalid), isEmpty);
      final parsed = parser.parse(adapterId: KingProtocolAdapterId.singBox, payload: valid);
      expect(parsed, hasLength(1));
      expect(parsed.single.format, KingServerConfigFormat.singBoxJson);
    });

    test('recognizes WireGuard and AmneziaWG profile files', () {
      final privateKey = base64Encode(List<int>.filled(32, 7));
      final publicKey = base64Encode(List<int>.filled(32, 9));
      final wg = '[Interface]\\nPrivateKey = ' + privateKey +
          '\\nAddress = 10.0.0.2/32\\n[Peer]\\nPublicKey = ' + publicKey +
          '\\nAllowedIPs = 0.0.0.0/0, ::/0\\nEndpoint = vpn.example.org:51820\\n';
      final awg = '[Interface]\\nPrivateKey = ' + privateKey +
          '\\nAddress = 10.0.0.2/32\\nS4 = 20\\n[Peer]\\nPublicKey = ' + publicKey +
          '\\nAllowedIPs = 0.0.0.0/0\\nEndpoint = vpn.example.org:51820\\n';
      expect(parser.parse(adapterId: KingProtocolAdapterId.wireGuard, payload: wg).single.format,
          KingServerConfigFormat.wireGuardConfig);
      expect(parser.parse(adapterId: KingProtocolAdapterId.amneziaWg, payload: awg).single.format,
          KingServerConfigFormat.amneziaWgConfig);
      expect(parser.parse(adapterId: KingProtocolAdapterId.wireGuard,
          payload: 'wireguard://private-key@example.org:51820').single.format,
          KingServerConfigFormat.wireGuardConfig);
      final reorderedIpv6 = '[Peer]\\r\\nEndpoint = [2001:db8::1]:51820\\r\\nAllowedIPs = ::/0, 192.0.2.0/24\\r\\nPublicKey = $publicKey\\r\\n[Interface]\\r\\nAddress = 10.0.0.2/32\\r\\nPrivateKey = $privateKey\\r\\n';
      expect(parser.parse(adapterId: KingProtocolAdapterId.wireGuard, payload: reorderedIpv6),
          hasLength(1));
    });

    test('parses multiple concatenated WireGuard profiles from one feed', () {
      final firstPrivate = base64Encode(List<int>.filled(32, 7));
      final firstPublic = base64Encode(List<int>.filled(32, 9));
      final secondPrivate = base64Encode(List<int>.filled(32, 8));
      final secondPublic = base64Encode(List<int>.filled(32, 10));
      final first = '''
[Interface]
PrivateKey = $firstPrivate
Address = 10.0.0.2/32
[Peer]
PublicKey = $firstPublic
AllowedIPs = 0.0.0.0/0
Endpoint = first.example.org:51820
''';
      final second = '''
[Interface]
PrivateKey = $secondPrivate
Address = 10.0.1.2/32
[Peer]
PublicKey = $secondPublic
AllowedIPs = ::/0
Endpoint = second.example.org:51820
''';
      final profiles = parser.parse(
        adapterId: KingProtocolAdapterId.wireGuard,
        payload: '$first\\n$second',
        sourceId: 'multi-wireguard',
      );
      expect(profiles, hasLength(2));
      expect(profiles.map((profile) => profile.sourceId).toSet(),
          {'multi-wireguard'});
      expect(profiles.map((profile) => profile.raw).toSet(),
          {first.trim(), second.trim()});
    });

    test('keeps valid WireGuard profiles when a neighboring feed entry is malformed', () {
      final privateKey = base64Encode(List<int>.filled(32, 7));
      final publicKey = base64Encode(List<int>.filled(32, 9));
      final valid = '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:51820
''';
      const invalid = '''
[Interface]
PrivateKey = invalid
Address = 10.0.1.2/32
[Peer]
PublicKey = invalid
AllowedIPs = ::/0
Endpoint = bad.example.org:51820
''';
      final profiles = parser.parse(
        adapterId: KingProtocolAdapterId.wireGuard,
        payload: '$valid\\n$invalid',
      );
      expect(profiles, hasLength(1));
      expect(profiles.single.raw, valid.trim());
    });

    test('decodes Base64 multi-profile WireGuard feeds with escaped or real line breaks', () {
      final privateA = base64Encode(List<int>.filled(32, 7));
      final publicA = base64Encode(List<int>.filled(32, 9));
      final privateB = base64Encode(List<int>.filled(32, 8));
      final publicB = base64Encode(List<int>.filled(32, 10));
      final first = '[Interface]\\nPrivateKey = $privateA\\nAddress = 10.0.0.2/32\\n[Peer]\\nPublicKey = $publicA\\nAllowedIPs = 0.0.0.0/0\\nEndpoint = a.example.org:51820\\n';
      final second = '[Interface]\\nPrivateKey = $privateB\\nAddress = 10.0.1.2/32\\n[Peer]\\nPublicKey = $publicB\\nAllowedIPs = ::/0\\nEndpoint = b.example.org:51820\\n';
      final encoded = base64Encode(utf8.encode('$first$second'));
      final wrapped = encoded.replaceAllMapped(
        RegExp(r'.{1,64}'),
        (match) => '${match[0]}\n',
      );
      final profiles = parser.parse(
        adapterId: KingProtocolAdapterId.wireGuard,
        payload: wrapped,
      );
      expect(profiles, hasLength(2));
      expect(profiles.first.format, KingServerConfigFormat.wireGuardConfig);
    });

    test('rejects malformed WireGuard key material and invalid AllowedIPs', () {
      const invalidKey = '[Interface]\nPrivateKey = key\n[Peer]\nPublicKey = key\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
      final privateKey = base64Encode(List<int>.filled(32, 7));
      final publicKey = base64Encode(List<int>.filled(32, 9));
      final invalidNetwork = '[Interface]\nPrivateKey = $privateKey\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/99\nEndpoint = vpn.example.org:51820\n';
      expect(parser.parse(adapterId: KingProtocolAdapterId.wireGuard, payload: invalidKey), isEmpty);
      expect(parser.parse(adapterId: KingProtocolAdapterId.wireGuard, payload: invalidNetwork), isEmpty);
    });

    test('recognizes OpenConnect endpoints and Shroudly upstream proxies', () {
      expect(parser.parse(adapterId: KingProtocolAdapterId.openConnect,
          payload: 'https://vpn.example.org').single.format,
          KingServerConfigFormat.openConnectEndpoint);
      expect(parser.parse(adapterId: KingProtocolAdapterId.shroudly,
          payload: 'socks5://user:pass@127.0.0.1:1080').single.format,
          KingServerConfigFormat.socksOrHttpProxy);
    });

    test('requires authentication for Hysteria2 and Shadowsocks share links', () {
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.hysteria2,
          payload: 'hy2://example.org:443',
        ),
        isEmpty,
      );
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.shadowsocks,
          payload: 'ss://example.org:8388',
        ),
        isEmpty,
      );
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.hysteria2,
          payload: 'hy2://token@example.org:443',
        ),
        hasLength(1),
      );
    });

    test('parses Hysteria 2 share links with auth, host and port', () {
      final profiles = parser.parse(
        adapterId: KingProtocolAdapterId.hysteria2,
        payload: 'hy2://token@example.org:443?sni=example.org',
        sourceId: 'fixture',
      );
      expect(profiles, hasLength(1));
      expect(profiles.single.format, KingServerConfigFormat.hysteria2Uri);
      expect(profiles.single.raw, 'hy2://token@example.org:443?sni=example.org');
      expect(
        parser.parse(adapterId: KingProtocolAdapterId.hysteria2,
            payload: 'hy2://token@example.org:443'),
        hasLength(1),
      );
      expect(
        KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.hysteria2),
        isNotEmpty,
      );
    });

    test('isolates failed sources and retains healthy Hysteria2 profiles', () async {
      final sync = KingServerSourceSync(fetchText: (url) async {
        if (url.toLowerCase().contains('10dream')) throw StateError('temporary outage');
        return 'hy2://token@example.org:443';
      });
      final result = await sync.refresh(KingProtocolAdapterId.hysteria2);
      expect(result.profiles, hasLength(1), reason: result.failures.map((failure) => '${failure.sourceId}: ${failure.message}').join('\\n'));
      expect(result.failures, hasLength(1));
    });

    test('honors sub-hour publisher cadence without inventing unknown schedules', () {
      const fast = KingProtocolServerSource(
        id: 'fast', name: 'Fast feed', url: 'https://example.org/feed',
        kind: KingServerSourceKind.publicSubscription,
        formats: {KingServerConfigFormat.hysteria2Uri},
        adapterIds: {'hysteria2'}, updateCadence: '15m',
      );
      const hourly = KingProtocolServerSource(
        id: 'hourly', name: 'Hourly feed', url: 'https://example.org/hourly',
        kind: KingServerSourceKind.publicSubscription,
        formats: {KingServerConfigFormat.hysteria2Uri},
        adapterIds: {'hysteria2'}, updateCadence: 'hourly',
      );
      const unknown = KingProtocolServerSource(
        id: 'unknown', name: 'Unknown feed', url: 'https://example.org/unknown',
        kind: KingServerSourceKind.publicSubscription,
        formats: {KingServerConfigFormat.hysteria2Uri},
        adapterIds: {'hysteria2'},
      );
      expect(KingServerSourceRefreshScheduler.intervalForSource(fast),
          const Duration(minutes: 15));
      expect(KingServerSourceRefreshScheduler.intervalForSource(hourly),
          const Duration(hours: 1));
      expect(KingServerSourceRefreshScheduler.intervalForSource(unknown), isNull);
    });

    test('rejects cleartext feed URLs before making a network request', () async {
      final fetcher = KingHttpSourceFetcher();
      await expectLater(fetcher.fetch('http://example.org/feed'),
          throwsFormatException);
      fetcher.close(force: true);
    });

    test('rejects protocol links with missing or out-of-range ports', () {
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.hysteria2,
          payload: 'hy2://token@example.org',
        ),
        isEmpty,
      );
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.shadowsocks,
          payload: 'ss://YWVzLTI1Ni1nY206cGFzcw@example.org',
        ),
        isEmpty,
      );
    });

    test('rejects fractional sing-box ports', () {
      const fractional =
          '{"outbounds":[{"type":"hysteria2","server":"vpn.example.org","server_port":443.5}]}';
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.singBox,
          payload: fractional,
        ),
        isEmpty,
      );
    });

    test('uses the canonical WireGuard parser for structural validation', () {
      final privateKey = base64Encode(List<int>.filled(32, 7));
      final publicKey = base64Encode(List<int>.filled(32, 9));
      final malformed = '''
[Interface]
PrivateKey = $privateKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:51820
[Peer]
PublicKey = $publicKey
''';
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.wireGuard,
          payload: malformed,
        ),
        isEmpty,
      );
      final invalidPort = '''
[Interface]
PrivateKey = $privateKey
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:70000
''';
      expect(
        parser.parse(
          adapterId: KingProtocolAdapterId.wireGuard,
          payload: invalidPort,
        ),
        isEmpty,
      );
    });

    test('bounds parallel source fetches and preserves catalog ordering', () async {
      var active = 0;
      var maximumActive = 0;
      var started = 0;
      final expectedCount = KingProtocolServerSourceCatalog.forAdapter(
        KingProtocolAdapterId.hysteria2,
      ).length;
      final sync = KingServerSourceSync(
        maxConcurrentFetches: 3,
        fetchText: (url) async {
          final ordinal = started++;
          active++;
          if (active > maximumActive) maximumActive = active;
          await Future<void>.delayed(
            Duration(milliseconds: (4 - ordinal % 4) * 2),
          );
          active--;
          return 'hy2://token$ordinal@example.org:443';
        },
      );

      final result = await sync.refresh(KingProtocolAdapterId.hysteria2);
      expect(started, expectedCount);
      expect(maximumActive, greaterThan(1));
      expect(maximumActive, lessThanOrEqualTo(3));
      expect(result.failures, isEmpty);
      expect(
        result.profiles.map((profile) => profile.raw).toList(),
        List<String>.generate(
          expectedCount,
          (index) => 'hy2://token$index@example.org:443',
        ),
      );
    });

    test('coalesces concurrent refreshes for the same adapter', () async {
      final gate = Completer<String>();
      var calls = 0;
      final sync = KingServerSourceSync(fetchText: (url) {
        calls++;
        return gate.future;
      });
      final scheduler = KingServerSourceRefreshScheduler(
        sync: sync,
        onResult: (_) async {},
      );
      final first = scheduler.refreshNow(KingProtocolAdapterId.hysteria2);
      final second = scheduler.refreshNow(KingProtocolAdapterId.hysteria2);
      expect(identical(first, second), isTrue);
      gate.complete('hy2://token@example.org:443');
      await first;
      expect(
        calls,
        KingProtocolServerSourceCatalog.forAdapter(KingProtocolAdapterId.hysteria2).length,
      );
      scheduler.dispose();
    });
  });

}