import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_forgery_remaining_components.dart';

void main() {
  group('KING remaining component structural analyzer', () {
    test('covers the complete 190-ID inspection inventory without duplicates', () {
      expect(KingForgeryRemainingComponentAnalyzer.componentIds, hasLength(190));
      expect(
        KingForgeryRemainingComponentAnalyzer.componentIds.toSet(),
        hasLength(190),
      );
      expect(
        KingForgeryRemainingComponentAnalyzer.componentIds.toSet(),
        containsAll(const [1, 2, 6, 7, 10, 18, 20, 21, 28, 29, 36, 39,
          46, 48, 50, 51, 58, 60, 77, 78, 79, 80, 82, 83, 88, 90, 91,
          94, 95, 109, 110, 113, 114, 115, 116, 117, 118, 119, 120, 121,
          122, 124, 125, 126, 127, 128, 129, 130, 133, 134, 135, 136, 137,
          138, 139, 140, 141, 142, 143, 144, 145, 151, 154, 159, 160, 161,
          162, 164, 166, 167, 168, 169, 170, 171, 172, 173, 176, 177, 178,
          179, 180, 184]),
      );
    });

    test('inspects static config fields without mutating owner input', () {
      final config = <String, dynamic>{
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'encryption': 'none'},
            'streamSettings': {
              'network': 'ws',
              'security': 'tls',
              'tlsSettings': {
                'fingerprint': 'chrome',
                'alpn': ['h2'],
                'curvePreferences': ['X25519'],
              },
              'wsSettings': {
                'path': '/edge',
                'headers': {'Host': 'edge.example.test'},
              },
              'sockopt': {'tcpFastOpen': true},
            },
          },
        ],
        'routing': {'rules': [
          {'type': 'field', 'domain': ['domain:example.test'], 'outboundTag': 'proxy'},
        ]},
      };
      final before = jsonEncode(config);
      final result = KingForgeryRemainingComponentAnalyzer.analyze(config);
      final rows = {
        for (final row in result['components'] as List)
          row['id'] as int: row,
      };

      expect(rows[1]?['status'], 'STRUCTURE_PRESENT');
      expect(rows[7]?['status'], 'STRUCTURE_PRESENT');
      expect(rows[77]?['status'], 'NEEDS_RUNTIME_EVIDENCE');
      expect(rows[79]?['structuralEvidence'], isFalse);
      // tcpFastOpen is a TCP option, not keep-alive evidence.
      expect(rows[109]?['structuralEvidence'], isFalse);
      expect(rows[122]?['structuralEvidence'], isTrue);
      expect(rows[169]?['structuralEvidence'], isTrue);
      expect(result['runtimeTrafficVerified'], isFalse);
      expect(result['dpiBypassVerified'], isFalse);
      expect(result['sourceUnchanged'], isTrue);
      expect(jsonEncode(config), before);
    });

    test('does not convert live network measurements into static claims', () {
      final result = KingForgeryRemainingComponentAnalyzer.analyze({
        'outbounds': [{'protocol': 'vless'}],
      });
      final rows = {
        for (final row in result['components'] as List)
          row['id'] as int: row,
      };
      for (final id in const [20, 21, 77, 78, 118, 126, 127, 128, 129,
        130, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
        151, 154, 162, 164, 171, 172, 173, 176, 177, 178, 179, 180]) {
        expect(rows[id]?['status'], 'NEEDS_RUNTIME_EVIDENCE');
      }
    });


    test('does not infer unrelated configuration as traffic capabilities', () {
      final result = KingForgeryRemainingComponentAnalyzer.analyze({
        'outbounds': [{
          'protocol': 'vless',
          'settings': {
            'address': 'edge.example.test',
            'ports': [443, 8443],
            'users': [{'id': '00000000-0000-4000-8000-000000000001'}],
          },
          'streamSettings': {
            'network': 'tcp',
            'security': 'tls',
            'tlsSettings': {
              'serverName': 'edge.example.test',
              'alpn': ['h2'],
              'fingerprint': 'chrome',
            },
            'tcpSettings': {'header': {'type': 'none'}},
            'sockopt': {
              'interface': 'wlan0',
              'tcpMaxSeg': 1360,
              'tcpUserTimeout': 30000,
              'tcpFastOpen': true,
            },
          },
        }],
        'routing': {'rules': [
          {'type': 'field', 'domain': ['domain:example.test'], 'outboundTag': 'proxy'},
        ]},
      });
      final rows = {
        for (final row in result['components'] as List)
          row['id'] as int: row,
      };
      for (final id in const [18, 29, 36, 39, 50, 51, 82, 94, 95, 110,
        116, 120, 121, 159, 166, 167, 168, 176, 177, 184]) {
        expect(rows[id]?['structuralEvidence'], isFalse, reason: 'component $id');
      }
      expect(rows[109]?['structuralEvidence'], isFalse);
      expect(rows[122]?['structuralEvidence'], isTrue);
      expect(rows[169]?['structuralEvidence'], isTrue);
    });

    test('recognizes explicit protocol configuration without treating transport as protocol mimicry', () {
      final result = KingForgeryRemainingComponentAnalyzer.analyze({
        'protocolAdaptation': {'mode': 'negotiate'},
        'outbounds': [{
          'protocol': 'vless',
          'settings': {},
          'streamSettings': {'network': 'tcp', 'security': 'tls'},
        }],
        'routing': {
          'staticRoutes': [{'destination': '203.0.113.0/24', 'gateway': '192.0.2.1'}],
        },
      });
      final rows = {
        for (final row in result['components'] as List)
          row['id'] as int: row,
      };
      expect(rows[168]?['structuralEvidence'], isTrue);
      expect(rows[184]?['structuralEvidence'], isTrue);
    });

  });
}
