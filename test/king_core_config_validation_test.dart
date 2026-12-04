import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_core_config_validation.dart';

void main() {
  group('Core-aware non-Xray profile validation', () {
    test('validates a sing-box profile without applying Xray schema rules', () {
      final config = jsonEncode({
        'inbounds': [{'type': 'tun', 'tag': 'tun-in'}],
        'outbounds': [
          {'type': 'direct', 'tag': 'direct'},
          {'type': 'selector', 'tag': 'proxy', 'outbounds': ['direct']},
        ],
        'route': {'auto_detect_interface': true},
      });
      expect(KingCoreConfigValidation.inspect(config, 'sing_box'), isEmpty);
    });

    test('requires matching native outbound types for libbox protocol profiles', () {
      final wrong = jsonEncode({
        'outbounds': [{'type': 'direct'}],
      });
      expect(KingCoreConfigValidation.inspect(wrong, 'hysteria2'),
          contains('core_outbound_mismatch:hysteria2'));
      expect(KingCoreConfigValidation.inspect(wrong, 'shadowsocks'),
          contains('core_outbound_mismatch:shadowsocks'));
      expect(KingCoreConfigValidation.inspect(wrong, 'wireguard'),
          contains('core_outbound_mismatch:wireguard'));
    });

    test('accepts native Hysteria2, Shadowsocks and WireGuard outbound schemas', () {
      for (final entry in <MapEntry<String, String>>[
        const MapEntry('hysteria2', 'hysteria2'),
        const MapEntry('shadowsocks', 'shadowsocks'),
        const MapEntry('wireguard', 'wireguard'),
      ]) {
        final config = jsonEncode({
          'outbounds': [{'type': entry.value, 'tag': 'proxy'}],
        });
        expect(KingCoreConfigValidation.inspect(config, entry.key), isEmpty);
      }
    });

    test('validates WireGuard and AmneziaWG INI identity independently', () {
      const wg = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\n';
      const awg = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\nJc = 4\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\n';
      expect(KingCoreConfigValidation.inspect(wg, 'wireguard'), isEmpty);
      expect(KingCoreConfigValidation.inspect(wg, 'amneziawg'),
          contains('amneziawg_obfuscation_parameters_missing'));
      expect(KingCoreConfigValidation.inspect(awg, 'amneziawg'), isEmpty);
    });

    test('validates repeated WireGuard peers independently and checks endpoints', () {
      const config = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:51820\n'
          'AllowedIPs = 0.0.0.0/0, ::/0\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = ::/0\n';
      expect(KingCoreConfigValidation.inspect(config, 'wireguard'), isEmpty);
      const invalidEndpoint = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:70000\nAllowedIPs = 0.0.0.0/0\n';
      expect(KingCoreConfigValidation.inspect(invalidEndpoint, 'wireguard'),
          contains('wireguard_invalid_peer_endpoint'));
      const missingPeerKey = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n'
          '[Peer]\nEndpoint = node.example:51820\nAllowedIPs = 10.0.0.0/8\n';
      expect(KingCoreConfigValidation.inspect(missingPeerKey, 'wireguard'),
          contains('wireguard_peer_key_missing_or_invalid'));
    });

    test('rejects invalid WireGuard key material and address', () {
      const badKey = '[Interface]\nPrivateKey = not-base64\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
          'Endpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\n';
      expect(KingCoreConfigValidation.inspect(badKey, 'wireguard'),
          contains('wireguard_private_key_missing_or_invalid'));
      const badAddress = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = invalid/999\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
          'Endpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\n';
      expect(KingCoreConfigValidation.inspect(badAddress, 'wireguard'),
          contains('wireguard_interface_address_missing_or_invalid'));
    });

    test('requires AmneziaWG obfuscation parameters in the interface section', () {
      const wrongSection = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\nJc = 4\n';
      expect(KingCoreConfigValidation.inspect(wrongSection, 'amneziawg'),
          contains('amneziawg_obfuscation_parameters_missing'));
      const invalidJitter = '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\nJc = 200\n'
          '[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = node.example:51820\nAllowedIPs = 0.0.0.0/0\n';
      expect(KingCoreConfigValidation.inspect(invalidJitter, 'amneziawg'),
          contains('amneziawg_invalid_jitter_parameters'));
    });

    test('validates Leaf native conf proxy entries without requiring optional General', () {
      expect(KingCoreConfigValidation.inspect(
          '[General]\nloglevel = warn\n[Proxy]\nnode = direct\n', 'nthlink'), isEmpty);
      expect(KingCoreConfigValidation.inspect(
          '[Proxy]\nnode = direct\n', 'nthlink'), isEmpty);
      expect(KingCoreConfigValidation.inspect(
          '[Proxy]\nss = shadowsocks, 1.2.3.4, 443, chacha20-ietf-poly1305, secret\n', 'nthlink'), isEmpty);
      expect(KingCoreConfigValidation.inspect('[General]\n[Proxy]\n', 'nthlink'),
          contains('leaf_proxy_entries_missing'));
      expect(KingCoreConfigValidation.inspect(
          '[Proxy]\nss = shadowsocks, host, invalid-port, cipher, secret\n', 'nthlink'),
          contains('leaf_invalid_proxy_entries:1'));
    });

    test('validates Leaf native JSON config format and routing sections', () {
      final config = jsonEncode({
        'log': {'level': 'warn'},
        'inbounds': [{'protocol': 'tun'}],
        'outbounds': [
          {'protocol': 'direct', 'tag': 'direct'},
          {'protocol': 'shadowsocks', 'tag': 'proxy'},
        ],
        'router': {'rules': []},
        'dns': {'servers': ['1.1.1.1']},
      });
      expect(KingCoreConfigValidation.inspect(config, 'nthlink'), isEmpty);
      final malformed = jsonEncode({
        'outbounds': 'not-a-list',
        'router': {'rules': 'not-a-list'},
      });
      final issues = KingCoreConfigValidation.inspect(malformed, 'nthlink');
      expect(issues, contains('leaf_invalid_outbounds_section'));
      expect(issues, contains('leaf_invalid_router_rules'));
      expect(KingCoreConfigValidation.inspect('{}', 'nthlink'),
          contains('leaf_outbounds_missing'));
    });

    test('reports duplicate tags and malformed DNS and route sections', () {
      final config = jsonEncode({
        'inbounds': [
          {'type': 'tun', 'tag': 'same'},
          {'type': 'mixed', 'tag': 'same'},
        ],
        'outbounds': [
          {'type': 'direct', 'tag': 'dup'},
          {'type': 'selector', 'tag': 'dup', 'outbounds': ['direct']},
        ],
        'dns': {'servers': 'not-a-list'},
        'route': {'rules': 'not-a-list', 'final': 42},
      });
      final issues = KingCoreConfigValidation.inspect(config, 'sing_box');
      expect(issues, contains('duplicate_inbound_tag_for_sing_box:same'));
      expect(issues, contains('duplicate_outbound_tag_for_sing_box:dup'));
      expect(issues, contains('invalid_dns_servers_for_sing_box'));
      expect(issues, contains('invalid_route_rules_for_sing_box'));
      expect(issues, contains('invalid_route_final_for_sing_box'));
    });

    test('validates native libbox server, TLS, transport and multiplex shapes', () {
      final valid = jsonEncode({
        'outbounds': [{
          'type': 'vless',
          'tag': 'proxy',
          'server': 'vpn.example',
          'server_port': 443,
          'tls': {
            'enabled': true,
            'server_name': 'vpn.example',
            'alpn': ['h2', 'http/1.1'],
            'utls': {'enabled': true},
            'reality': {'enabled': true},
            'ech': {'enabled': false},
          },
          'transport': {
            'type': 'ws',
            'path': '/tunnel',
            'headers': {'Host': 'vpn.example'},
          },
          'multiplex': {
            'enabled': true,
            'protocol': 'smux',
            'max_connections': 4,
            'max_streams': 32,
          },
        }],
      });
      expect(KingCoreConfigValidation.inspect(valid, 'sing_box'), isEmpty);

      final malformed = jsonEncode({
        'outbounds': [{
          'type': 'vless',
          'tag': 'proxy',
          'server': '',
          'server_port': 70000,
          'tls': {
            'enabled': 'yes',
            'server_name': '',
            'alpn': ['h2', 42],
            'utls': [],
          },
          'transport': {
            'type': '',
            'path': 42,
            'headers': [],
          },
          'multiplex': {
            'enabled': 'yes',
            'max_connections': 0,
            'max_streams': 'many',
          },
        }],
      });
      final issues = KingCoreConfigValidation.inspect(malformed, 'sing_box');
      expect(issues, contains('invalid_outbound_server_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_server_port_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_tls_enabled_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_tls_alpn_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_tls_utls_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_transport_headers_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_multiplex_enabled_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_multiplex_max_streams_for_sing_box:0'));
    });

    test('validates remote server host syntax and transport header safety', () {
      final invalidServer = jsonEncode({
        'outbounds': [{
          'type': 'vless',
          'server': 'bad host/name',
          'transport': {
            'type': 'ws',
            'headers': {'Host': 'edge.example', 'X-Bad': 'line\\r\\ninjection'},
          },
        }],
      });
      final issues = KingCoreConfigValidation.inspect(invalidServer, 'sing_box');
      expect(issues, contains('invalid_outbound_server_for_sing_box:0'));
      expect(issues, contains('invalid_outbound_transport_headers_for_sing_box:0'));

      final validAddresses = jsonEncode({
        'outbounds': [
          {'type': 'vless', 'server': 'vpn.example'},
          {'type': 'wireguard', 'server': '2001:db8::1'},
          {'type': 'hysteria2', 'server': '203.0.113.8'},
        ],
      });
      expect(KingCoreConfigValidation.inspect(validAddresses, 'sing_box'), isEmpty);
    });

    test('rejects malformed native section and inbound item types', () {
      final config = jsonEncode({
        'log': [],
        'inbounds': [{'tag': 'missing-type'}],
        'outbounds': [{'type': 'direct'}],
        'route': [],
      });
      final issues = KingCoreConfigValidation.inspect(config, 'sing_box');
      expect(issues, contains('invalid_log_section_for_sing_box'));
      expect(issues, contains('invalid_inbound_for_sing_box:0'));
      expect(issues, contains('invalid_route_section_for_sing_box'));
    });

    test('rejects malformed, empty and unknown-core profiles explicitly', () {
      expect(KingCoreConfigValidation.inspect('', 'sing_box'), contains('empty_config'));
      expect(KingCoreConfigValidation.inspect('{bad', 'sing_box'),
          contains('invalid_json_for_sing_box'));
      expect(KingCoreConfigValidation.inspect('{}', 'mystery'),
          contains('unknown_core:mystery'));
    });
  });
}
