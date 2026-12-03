import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/own_vpn.dart';

void main() {
  group('KING native core profile detection', () {
    test('selects the dedicated runtime for URI and INI profiles', () {
      expect(ownVpnDetectCoreId('hy2://token@example.org:443'), 'hysteria2');
      expect(ownVpnDetectCoreId('hysteria2://token@example.org:443'), 'hysteria2');
      expect(ownVpnDetectCoreId('hysteria://token@example.org:443'), 'hysteria2');
      expect(ownVpnDetectCoreId('ss://YWVzLTI1Ni1nY206cGFzcw==@example.org:8388'), 'shadowsocks');
      expect(ownVpnDetectCoreId('shadowsocks://YWVzLTI1Ni1nY206cGFzcw==@example.org:8388'), 'shadowsocks');
      expect(ownVpnDetectCoreId('wg://private@example.org:51820'), 'wireguard');

      const wireGuard = '[Interface]\nPrivateKey = private\nAddress = 10.0.0.2/32\n'
          '[Peer]\nPublicKey = public\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
      const amneziaS4 = '[Interface]\nPrivateKey = private\nAddress = 10.0.0.2/32\nS4 = 20\n'
          '[Peer]\nPublicKey = public\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
      expect(ownVpnDetectCoreId(wireGuard), 'wireguard');
      expect(ownVpnDetectCoreId(amneziaS4), 'amneziawg');
      expect(ownVpnDetectCoreId('[General]\n[Proxy]\n'), 'nthlink');
    });

    test('prefers sing-box outbound identity over a Leaf inbound marker', () {
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'type': 'wireguard'}],
        'inbounds': [{'protocol': 'tun'}],
      })), 'wireguard');
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'type': 'hysteria2'}],
      })), 'hysteria2');
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'type': 'shadowsocks'}],
      })), 'shadowsocks');
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'type': 'direct'}],
      })), 'sing_box');
      expect(ownVpnDetectCoreId(jsonEncode({
        'inbounds': [{'protocol': 'tun'}],
      })), 'nthlink');

      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [
          {'protocol': 'direct', 'tag': 'direct'},
          {'protocol': 'shadowsocks', 'tag': 'proxy'},
        ],
        'router': {'rules': []},
        'dns': {'servers': ['1.1.1.1']},
      })), 'nthlink');
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'protocol': 'direct'}],
        'router': {'rules': []},
      })), 'nthlink');
      expect(ownVpnDetectCoreId(jsonEncode({
        'outbounds': [{'protocol': 'vless'}],
      })), 'xray');
    });
  });
}
