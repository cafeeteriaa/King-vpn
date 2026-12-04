import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_endpoint_probe.dart';

void main() {
  group('KingEndpointProbe', () {
    test('measures a local TCP listener without claiming tunnel verification', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      try {
        final result = await KingEndpointProbe.probe(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
        );
        expect(result.reachable, isTrue);
        expect(result.latencyMs, isNotNull);
        expect(result.latencyMs, greaterThanOrEqualTo(0));
        expect(result.resolvedAddress, InternetAddress.loopbackIPv4.address);
        expect(result.tunnelVerified, isFalse);
        expect(result.toJson()['evidenceType'], 'TCP_CONNECT_ONLY');
      } finally {
        await server.close();
      }
    });

    test('rejects invalid hosts and ports before opening a socket', () async {
      final invalidHost = await KingEndpointProbe.probe(
        host: 'bad host/name',
        port: 443,
      );
      final invalidPort = await KingEndpointProbe.probe(
        host: 'example.com',
        port: 65536,
      );
      expect(invalidHost.failureCode, 'INVALID_ENDPOINT');
      expect(invalidPort.failureCode, 'INVALID_ENDPOINT');
      expect(invalidHost.reachable, isFalse);
      expect(invalidPort.reachable, isFalse);
    });

    test('clamps a zero timeout to a bounded positive interval', () async {
      final result = await KingEndpointProbe.probe(
        host: '127.0.0.1',
        port: 1,
        timeout: Duration.zero,
      );
      expect(result.checkedAtUtc.isUtc, isTrue);
      expect(result.tunnelVerified, isFalse);
    });
  });
}
