import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import '../lib/king_engine_sources.dart';
import '../lib/king_auto_switch.dart';

void main() {
  group('KING public source destination policy', () {
    test('rejects IPv4 private, loopback, link-local, carrier NAT and reserved ranges', () {
      for (final value in <String>[
        '0.0.0.0',
        '10.1.2.3',
        '100.64.0.1',
        '127.0.0.1',
        '169.254.1.1',
        '172.16.0.1',
        '172.31.255.254',
        '192.0.2.10',
        '192.168.1.1',
        '198.18.0.1',
        '198.51.100.10',
        '203.0.113.10',
        '224.0.0.1',
        '240.0.0.1',
      ]) {
        expect(
          KingSourceAddressPolicy.isPublic(InternetAddress(value)),
          isFalse,
          reason: '$value must not be a public source destination',
        );
      }
    });

    test('accepts representative globally routable IPv4 addresses', () {
      for (final value in <String>['1.1.1.1', '8.8.8.8', '93.184.216.34']) {
        expect(KingSourceAddressPolicy.isPublic(InternetAddress(value)), isTrue);
      }
    });

    test('rejects IPv6 unspecified, loopback, ULA, link-local, multicast and mapped private IPv4', () {
      for (final value in <String>[
        '::',
        '::1',
        'fc00::1',
        'fd12:3456::1',
        'fe80::1',
        'ff02::1',
        '::ffff:192.168.1.1',
        '2001:db8::1',
      ]) {
        expect(
          KingSourceAddressPolicy.isPublic(InternetAddress(value)),
          isFalse,
          reason: '$value must not be a public source destination',
        );
      }
    });

    test('accepts representative globally routable IPv6 addresses', () {
      expect(KingSourceAddressPolicy.isPublic(InternetAddress('2606:4700:4700::1111')), isTrue);
    });
  });


  group('Xray and sing-box legacy source integration', () {
    test('bridges all 50 unique legacy feeds into the engine refresh catalog', () {
      for (final engineId in [KingEngineId.xray, KingEngineId.singBox]) {
        final sources = KingEngineServerSourceCatalog.forEngine(engineId);
        final legacy = sources.where((source) => source.id.startsWith('legacy_')).toList();
        expect(legacy, hasLength(engineId == KingEngineId.xray ? 50 : 49), reason: engineId);
        expect(legacy.map((source) => source.url).toSet(), hasLength(engineId == KingEngineId.xray ? 50 : 49), reason: engineId);
        expect(sources, hasLength(greaterThanOrEqualTo(50)), reason: '$engineId must retain at least 50 distinct source records including protocol-declared native feeds');
        expect(sources.map((source) => source.url).toSet(), hasLength(sources.length),
            reason: 'duplicate feed URLs must be deduplicated for $engineId');
        expect(legacy.every((source) => source.engineIds.contains(engineId)), isTrue);
      }
    });

    test('does not mislabel mixed legacy feeds as Hysteria2, WireGuard or AmneziaWG sources', () {
      for (final engineId in [
        KingEngineId.hysteria2,
        KingEngineId.wireGuard,
        KingEngineId.amneziaWg,
      ]) {
        expect(
          KingEngineServerSourceCatalog.forEngine(engineId)
              .where((source) => source.id.startsWith('legacy_')),
          isEmpty,
          reason: engineId,
        );
      }
    });

    test('Xray parser accepts supported share links and complete Xray JSON only', () {
      final parser = KingServerPayloadParser();
      const vmess = 'vmess://eyJ2IjoiMiIsInBzIjoiZml4dHVyZSIsImFkZCI6InZtZXNzLmV4YW1wbGUub3JnIiwicG9ydCI6IjQ0MyIsImlkIjoiMTIzNDU2NzgtMTIzNC0xMjM0LTEyMzQtMTIzNDU2Nzg5MDEyIiwiYWlkIjoiMCIsIm5ldCI6InRjcCIsInR5cGUiOiJub25lIiwidGxzIjoidGxzIn0=';
      final links = parser.parse(
        engineId: KingEngineId.xray,
        sourceId: 'fixture',
        payload: [
          'vless://12345678-1234-1234-1234-123456789012@vless.example.org:443?security=tls',
          'trojan://secret@trojan.example.org:443',
          'ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.org:8388',
          vmess,
          'ftp://invalid.example.org:21',
          'vmess://not-a-valid-base64-profile',
        ].join('\n'),
      );
      expect(links, hasLength(4));
      expect(links.where((profile) => profile.format == KingServerConfigFormat.mixedShareLinks),
          hasLength(3));
      expect(links.where((profile) => profile.format == KingServerConfigFormat.shadowsocksUri),
          hasLength(1));

      final json = parser.parse(
        engineId: KingEngineId.xray,
        sourceId: 'json-fixture',
        payload: '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"node.example.org","port":443}]}}]}',
      );
      expect(json, hasLength(1));
      expect(json.single.format, KingServerConfigFormat.xraySubscription);
      expect(parser.parse(
        engineId: KingEngineId.xray,
        payload: '{"outbounds":[{"protocol":"vless","settings":{}}]}',
      ), isEmpty);
      expect(parser.parse(
        engineId: KingEngineId.xray,
        payload: '{"outbounds":[{"protocol":"freedom","settings":{}}]}',
      ), isEmpty);
      final singBoxVmess = parser.parse(
        engineId: KingEngineId.singBox,
        sourceId: 'singbox-vmess-fixture',
        payload: vmess,
      );
      expect(singBoxVmess, hasLength(1));
      expect(singBoxVmess.single.format, KingServerConfigFormat.mixedShareLinks);
    });
  });

  group('OpenVPN generated directory ingestion', () {
    test('fetches individual .ovpn profiles and skips non-HTTPS or non-profile entries', () async {
      final requests = <String>[];
      final sync = KingServerSourceSync(fetchText: (url) async {
        requests.add(url);
        if (url.contains('api.github.com/repos/9xN/auto-ovpn/contents/configs')) {
          return '[{"name":"one.ovpn","download_url":"https://raw.githubusercontent.com/9xN/auto-ovpn/main/configs/one.ovpn"},{"name":"readme.md","download_url":"https://raw.githubusercontent.com/9xN/auto-ovpn/main/configs/readme.md"},{"name":"two.ovpn","download_url":"https://raw.githubusercontent.com/9xN/auto-ovpn/main/configs/two.ovpn"},{"name":"bad.ovpn","download_url":"http://127.0.0.1/bad.ovpn"}]';
        }
        if (url.endsWith('/one.ovpn')) return 'client\nproto udp\nremote one.example.org 1194\n';
        if (url.endsWith('/two.ovpn')) return 'client\nproto tcp\nremote two.example.org 443\n';
        throw StateError('unexpected URL: $url');
      });
      final result = await sync.refresh(KingEngineId.openVpn);
      expect(result.failures, isEmpty);
      expect(result.profiles, hasLength(2));
      expect(result.profiles.every((p) => p.format == KingServerConfigFormat.openVpnProfile), isTrue);
      expect(requests, hasLength(3));
      expect(requests.any((url) => url.startsWith('http://127.0.0.1')), isFalse);
    });
  });
}
