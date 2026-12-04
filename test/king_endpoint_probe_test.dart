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

  group('KingEndpointDiagnostics', () {
    test('resolves localhost and reports bounded DNS timing', () async {
      final result = await KingEndpointDiagnostics.resolve(host: 'localhost');
      expect(result.successful, isTrue);
      expect(result.addresses, isNotEmpty);
      expect(result.latencyMs, isNotNull);
      expect(result.toJson()['tunnelVerified'], isFalse);
    });

    test('rejects malformed DNS names without network access', () async {
      final result = await KingEndpointDiagnostics.resolve(host: 'bad host/name');
      expect(result.successful, isFalse);
      expect(result.failureCode, 'INVALID_HOST');
    });

    test('validates HTTP status and follows a bounded redirect chain', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final subscription = server.listen((request) async {
        if (request.uri.path == '/redirect') {
          request.response.statusCode = HttpStatus.found;
          request.response.headers.set(HttpHeaders.locationHeader, '/ok');
        } else {
          request.response.statusCode = HttpStatus.noContent;
        }
        await request.response.close();
      });
      try {
        final result = await KingEndpointDiagnostics.httpGet(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
          path: '/redirect',
        );
        expect(result.successful, isTrue);
        expect(result.httpStatus, HttpStatus.noContent);
        expect(result.redirectCount, 1);
        expect(result.toJson()['tunnelVerified'], isFalse);
      } finally {
        await subscription.cancel();
        await server.close(force: true);
      }
    });

    test('reports rejected HTTP status while preserving response evidence', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final subscription = server.listen((request) async {
        request.response.statusCode = HttpStatus.serviceUnavailable;
        await request.response.close();
      });
      try {
        final result = await KingEndpointDiagnostics.httpGet(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
        );
        expect(result.successful, isFalse);
        expect(result.httpStatus, HttpStatus.serviceUnavailable);
        expect(result.failureCode, 'HTTP_STATUS_REJECTED');
      } finally {
        await subscription.cancel();
        await server.close(force: true);
      }
    });

    test('rejects unsafe HTTP paths and invalid ports', () async {
      final badPath = await KingEndpointDiagnostics.httpGet(
        host: '127.0.0.1', port: 80, secure: false, path: '//evil.example',
      );
      final badPort = await KingEndpointDiagnostics.tlsHandshake(
        host: '127.0.0.1', port: 70000,
      );
      expect(badPath.failureCode, 'INVALID_ENDPOINT');
      expect(badPort.failureCode, 'INVALID_ENDPOINT');
    });
  });


    test('TLS diagnostic rejects a plaintext listener using normal certificate checks', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final subscription = server.listen((socket) {
        socket.add('HTTP/1.1 400 Bad Request\\r\\n\\r\\n'.codeUnits);
        socket.flush().whenComplete(socket.destroy);
      });
      try {
        final result = await KingEndpointDiagnostics.tlsHandshake(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
        );
        expect(result.successful, isFalse);
        expect(result.failureCode, 'TLS_VALIDATION_FAILED');
        expect(result.toJson()['tunnelVerified'], isFalse);
      } finally {
        await subscription.cancel();
        await server.close();
      }
    });

}
