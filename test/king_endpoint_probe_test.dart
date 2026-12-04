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
        final result = await KingEndpointDiagnostics.httpRequest(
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
        final result = await KingEndpointDiagnostics.httpRequest(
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
      final badPath = await KingEndpointDiagnostics.httpRequest(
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
        socket.add('HTTP/1.1 400 Bad Request\r\n\r\n'.codeUnits);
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


  group('bounded HTTP method and response metadata', () {
    test('supports HEAD and OPTIONS without sending a request body', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final seen = <String>[];
      final subscription = server.listen((request) async {
        seen.add(request.method);
        request.response.headers.contentType = ContentType.text;
        request.response.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
        request.response.headers.set(HttpHeaders.contentLengthHeader, '123');
        request.response.statusCode = HttpStatus.ok;
        if (request.method == 'OPTIONS') {
          request.response.add(List<int>.filled(123, 65));
        }
        await request.response.close();
      });
      try {
        final head = await KingEndpointDiagnostics.httpRequest(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
          method: 'HEAD',
        );
        final options = await KingEndpointDiagnostics.httpRequest(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
          method: 'OPTIONS',
        );
        expect(head.successful, isTrue);
        expect(head.requestMethod, 'HEAD');
        expect(head.contentLength, 123);
        expect(head.responseHeaders['content-type'], contains('text/plain'));
        expect(head.responseBytesRead, 0);
        expect(options.successful, isTrue);
        expect(options.requestMethod, 'OPTIONS');
        expect(seen, ['HEAD', 'OPTIONS']);
      } finally {
        await subscription.cancel();
        await server.close(force: true);
      }
    });

    test('rejects unsupported or body-capable HTTP methods', () async {
      for (final method in ['POST', 'PUT', 'PATCH', 'DELETE', 'TRACE', 'CONNECT']) {
        final result = await KingEndpointDiagnostics.httpRequest(
          host: '127.0.0.1', port: 80, method: method,
        );
        expect(result.successful, isFalse);
        expect(result.failureCode, 'INVALID_ENDPOINT');
      }
    });

    test('caps response body reads at one mebibyte', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final subscription = server.listen((request) async {
        request.response.headers.contentLength = 2 * 1024 * 1024;
        request.response.add(List<int>.filled(2 * 1024 * 1024, 65));
        await request.response.close();
      });
      try {
        final result = await KingEndpointDiagnostics.httpRequest(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
          maxResponseBytes: 2 * 1024 * 1024,
        );
        expect(result.successful, isTrue);
        expect(result.responseBytesRead, lessThanOrEqualTo(1024 * 1024));
        expect(result.contentLength, 2 * 1024 * 1024);
      } finally {
        await subscription.cancel();
        await server.close(force: true);
      }
    });
  });


    test('blocks redirects to a different origin', () async {
      final destination = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      var destinationRequests = 0;
      final destinationSub = destination.listen((request) async {
        destinationRequests++;
        request.response.statusCode = HttpStatus.ok;
        await request.response.close();
      });
      final source = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final sourceSub = source.listen((request) async {
        request.response.statusCode = HttpStatus.found;
        request.response.headers.set(
          HttpHeaders.locationHeader,
          'http://127.0.0.1:' + destination.port.toString() + '/private',
        );
        await request.response.close();
      });
      try {
        final result = await KingEndpointDiagnostics.httpRequest(
          host: InternetAddress.loopbackIPv4.address,
          port: source.port,
          secure: false,
        );
        expect(result.successful, isFalse);
        expect(result.failureCode, 'CROSS_ORIGIN_REDIRECT_BLOCKED');
        expect(destinationRequests, 0);
      } finally {
        await sourceSub.cancel();
        await destinationSub.cancel();
        await source.close(force: true);
        await destination.close(force: true);
      }
    });


  group('bounded HTTP request sequence', () {
    test('executes a bounded sequence and reports each response', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      var requests = 0;
      final subscription = server.listen((request) async {
        requests++;
        request.response.statusCode = HttpStatus.noContent;
        await request.response.close();
      });
      try {
        final result = await KingEndpointDiagnostics.httpSequence(
          host: InternetAddress.loopbackIPv4.address,
          port: server.port,
          secure: false,
          count: 3,
          interval: Duration.zero,
        );
        expect(result.requestsAttempted, 3);
        expect(result.successfulResponses, 3);
        expect(result.responses, hasLength(3));
        expect(result.failureCode, isNull);
        expect(result.totalElapsedMs, greaterThanOrEqualTo(0));
        expect(result.toJson()['tunnelVerified'], isFalse);
        expect(requests, 3);
      } finally {
        await subscription.cancel();
        await server.close(force: true);
      }
    });

    test('rejects unbounded request counts and delays', () async {
      final tooMany = await KingEndpointDiagnostics.httpSequence(
        host: '127.0.0.1', port: 80, count: 99,
      );
      final tooSlow = await KingEndpointDiagnostics.httpSequence(
        host: '127.0.0.1', port: 80, interval: const Duration(seconds: 10),
      );
      expect(tooMany.failureCode, 'INVALID_SEQUENCE');
      expect(tooSlow.failureCode, 'INVALID_SEQUENCE');
      expect(tooMany.requestsAttempted, 0);
      expect(tooSlow.requestsAttempted, 0);
    });
  });

}
