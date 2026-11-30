import 'package:flutter_test/flutter_test.dart';
import '../lib/conn_specs.dart';

void main() {
  test('repairs stray percent characters without changing valid escapes', () {
    final uri = parseConfigUri(
      'vless://00000000-0000-4000-8000-000000000001@example.com:443'
      '?security=tls&type=ws&path=%2Fedge%zz&host=cdn.example.com',
    );

    expect(uri, isNotNull);
    expect(uri!.host, 'example.com');
    expect(uri.queryParameters['path'], '/edge%zz');
    expect(uri.queryParameters['host'], 'cdn.example.com');
  });

  test('describes a valid endpoint even when its path has a stray percent', () {
    final spec = describeConfig(
      'vless://00000000-0000-4000-8000-000000000001@example.com:443'
      '?security=tls&type=ws&path=%2Fedge%zz#test',
    );

    expect(spec.host, 'example.com');
    expect(spec.port, '443');
    expect(spec.path, '/edge%zz');
  });

  test('parses Shadowsocks SIP002 encoded user-info and masks its password', () {
    final spec = describeConfig(
      'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388#secure',
    );

    expect(spec.host, 'example.com');
    expect(spec.port, '8388');
    expect(spec.encryption, 'aes-256-gcm');
    expect(spec.user, isNot('password'));
    expect(spec.user, contains('…'));
    expect(spec.name, 'secure');
  });

  test('parses bracketed IPv6 Shadowsocks endpoints without truncation', () {
    final spec = describeConfig(
      'ss://aes-256-gcm:very-secret@[2001:db8::1]:8388',
    );

    expect(spec.host, '2001:db8::1');
    expect(spec.port, '8388');
    expect(spec.encryption, 'aes-256-gcm');
    expect(spec.user, isNot('very-secret'));
  });

  test('normalizes bracketed IPv6 hosts for VLESS and Shadowsocks', () {
    final spec = describeConfig(
      'vless://00000000-0000-4000-8000-000000000001@[2001:db8::2]:443'
      '?security=tls&type=tcp',
    );

    expect(spec.host, '2001:db8::2');
    expect(spec.port, '443');
  });

  test('does not expose private key or seed query values in diagnostics', () {
    final spec = describeConfig(
      'vless://00000000-0000-4000-8000-000000000001@example.com:443'
      '?security=reality&key=private-material-123&seed=seed-secret-123',
    );

    expect(spec.extra, isNot(contains('private-material-123')));
    expect(spec.extra, isNot(contains('seed-secret-123')));
    expect(spec.extra, contains('key=priv…23'));
    expect(spec.extra, contains('seed=seed…23'));
  });

  test('malformed Shadowsocks input is contained as an empty spec', () {
    final spec = describeConfig('ss://not-valid-base64');

    expect(spec.protocol, 'ss');
    expect(spec.host, '-');
    expect(spec.port, '-');
  });
}
