import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import '../lib/king_six_protocol_scaffold.dart';

class _FakeDriver implements KingProtocolNativeDriver {
  _FakeDriver({
    this.startResult = true,
    this.trafficResult = true,
    List<bool>? verificationSequence,
  }) : verificationSequence = verificationSequence ?? const <bool>[];

  final bool startResult, trafficResult;
  final List<bool> verificationSequence;
  int _verificationIndex = 0;
  int starts = 0, verifications = 0, stops = 0;
  String? lastConfiguration;

  @override
  Future<bool> start(String configuration) async {
    starts++;
    lastConfiguration = configuration;
    return startResult;
  }

  @override
  Future<bool> verifyTunnelTraffic() async {
    verifications++;
    if (_verificationIndex < verificationSequence.length) {
      return verificationSequence[_verificationIndex++];
    }
    return trafficResult;
  }

  @override
  Future<void> stop() async {
    stops++;
  }
}

class _StopFailOnceDriver extends _FakeDriver {
  _StopFailOnceDriver() : super(trafficResult: false);

  @override
  Future<void> stop() async {
    stops++;
    if (stops == 1) throw StateError('simulated stop failure');
  }
}

void main() {
  test('catalog contains exactly the six selected protocol families', () {
    expect(KingSixProtocolCatalog.all, hasLength(6));
    expect(KingSixProtocolCatalog.all.map((e) => e.id).toSet(),
      {'xray', 'hysteria2', 'singbox', 'shadowsocks', 'wireguard', 'amneziawg'});
    expect(KingSixProtocolCatalog.find('xray')?.readiness, KingSixProtocolReadiness.integrated);
    expect(KingSixProtocolCatalog.snapshot()['protocolCount'], 6);
  });
  test('five new protocols consolidate onto two shared native runtimes', () {
    expect(KingSixProtocolCatalog.find('hysteria2')?.runtimeFamily,
      KingNativeRuntimeFamily.singBoxLibbox);
    expect(KingSixProtocolCatalog.find('singbox')?.runtimeFamily,
      KingNativeRuntimeFamily.singBoxLibbox);
    expect(KingSixProtocolCatalog.find('shadowsocks')?.runtimeFamily,
      KingNativeRuntimeFamily.singBoxLibbox);
    expect(KingSixProtocolCatalog.find('wireguard')?.runtimeFamily,
      KingNativeRuntimeFamily.amneziaWgGo);
    expect(KingSixProtocolCatalog.find('amneziawg')?.runtimeFamily,
      KingNativeRuntimeFamily.amneziaWgGo);
    expect(KingSixProtocolCatalog.all.where((s) =>
      s.readiness == KingSixProtocolReadiness.scaffoldOnly), hasLength(5));
  });
  test('Hysteria 2 and Shadowsocks accept only their own share URI schemes', () {
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.hysteria2, 'hy2://secret@example.org:443'), isTrue);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.hysteria2, 'hy2://example.org:443'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.hysteria2, 'hy2://@example.org:443'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.hysteria2, 'ss://secret@example.org:443'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.shadowsocks, 'ss://YWVzLTI1Ni1nY206c2VjcmV0@example.org:8388'), isTrue);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.shadowsocks, 'hy2://secret@example.org:443'), isFalse);
  });
  test('Hysteria2 normalizer rejects missing authentication password', () {
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.hysteria2, 'hy2://example.org:443'),
      isNull,
    );
  });
  test('Hysteria2 links normalize into sing-box outbounds without losing SNI', () {
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.hysteria2, 'hy2://token@example.org:443?sni=edge.example.org&insecure=1&alpn=h3&obfs=salamander&obfs-password=mask&upmbps=80&downmbps=300');
    expect(normalized?.runtimeFamily, KingNativeRuntimeFamily.singBoxLibbox);
    expect(normalized?.kind, 'singbox_outbound_fragment');
    final decoded = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    final outbound = (decoded['outbounds'] as List).single as Map<String, dynamic>;
    expect(outbound['type'], 'hysteria2');
    expect(outbound['server'], 'example.org');
    expect(outbound['password'], 'token');
    expect((outbound['tls'] as Map)['server_name'], 'edge.example.org');
    expect((outbound['tls'] as Map)['insecure'], isTrue);
    expect((outbound['tls'] as Map)['alpn'], ['h3']);
    expect(outbound['up_mbps'], 80);
    expect(outbound['down_mbps'], 300);
    expect((outbound['obfs'] as Map)['type'], 'salamander');
    expect((outbound['obfs'] as Map)['password'], 'mask');
  });
  test('Shadowsocks SIP002 credentials normalize into a sing-box outbound', () {
    final credentials = base64Encode(utf8.encode('chacha20-ietf-poly1305:secret:with:colon'));
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.shadowsocks, 'ss://$credentials@example.org:8388');
    expect(normalized?.kind, 'singbox_outbound_fragment');
    final decoded = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    final outbound = (decoded['outbounds'] as List).single as Map<String, dynamic>;
    expect(outbound['method'], 'chacha20-ietf-poly1305');
    expect(outbound['password'], 'secret:with:colon');
  });
  test('Shadowsocks preserves SIP003 plugin options and UDP-over-TCP', () {
    final credentials = base64Encode(utf8.encode('aes-256-gcm:secret'));
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.shadowsocks,
      'ss://$credentials@example.org:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example&uot=1');
    final decoded = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    final outbound = (decoded['outbounds'] as List).single as Map<String, dynamic>;
    expect(outbound['plugin'], 'obfs-local');
    expect(outbound['plugin_opts'], 'obfs=http;obfs-host=cdn.example');
    expect(outbound['udp_over_tcp'], isA<Map>());
  });
  test('Shadowsocks preserves separately encoded plugin_opts without dropping SIP003 options', () {
    final credentials = base64Encode(utf8.encode('aes-256-gcm:secret'));
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.shadowsocks,
      'ss://$credentials@example.org:8388?plugin=obfs-local%3Bobfs%3Dhttp&plugin_opts=obfs-host%3Dcdn.example');
    final outbound = ((jsonDecode(normalized!.payload) as Map)['outbounds'] as List).single as Map;
    expect(outbound['plugin_opts'], 'obfs=http;obfs-host=cdn.example');
  });
  test('unsupported Hysteria2 and Shadowsocks URI options fail closed', () {
    expect(KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.hysteria2, 'hy2://token@example.org:443?pinSHA256=abc'), isNull);
    final credentials = base64Encode(utf8.encode('aes-256-gcm:secret'));
    expect(KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.shadowsocks, 'ss://$credentials@example.org:8388?unknown=1'), isNull);
  });
  test('Hysteria2 validates port ranges and hopping interval ordering', () {
    const prefix = 'hy2://token@example.org:443?';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      '${prefix}server_ports=443,8443:8445&hop_interval=20s&hop_interval_max=45s'), isNotNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      '${prefix}server_ports=0:443'), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      '${prefix}server_ports=8445:8443'), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      '${prefix}hop_interval=45s&hop_interval_max=20s'), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      '${prefix}hop_interval=fast'), isNull);
  });
  test('Hysteria2 rejects malformed SNI and empty ALPN list members', () {
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.hysteria2,
        'hy2://token@example.org:443?sni=bad..example',
      ),
      isNull,
    );
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.hysteria2,
        'hy2://token@example.org:443?alpn=h3,,h2',
      ),
      isNull,
    );
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.hysteria2,
        'hy2://token@example.org:443?sni=edge.example.org&alpn=h3,h2',
      ),
      isNotNull,
    );
  });

  test('Shadowsocks rejects duplicate query keys', () {
    final credentials = base64Encode(utf8.encode('aes-256-gcm:secret'));
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.shadowsocks,
        'ss://$credentials@example.org:8388?uot=1&uot=0',
      ),
      isNull,
    );
  });

  test('duplicate Hysteria2 query keys are rejected instead of silently overwritten', () {
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.hysteria2,
      'hy2://token@example.org:443?sni=one.example&sni=two.example'), isNull);
  });
  test('Xray JSON requires a non-empty protocol outbound', () {
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.xray,
      '{"outbounds":[]}'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.xray,
      '{"outbounds":[{}]}'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.xray,
      '{"outbounds":[{"protocol":"freedom"}]}'), isTrue);
  });
  test('invalid share links are not normalized into native configs', () {
    expect(KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.shadowsocks, 'ss://not-base64@example.org:8388'), isNull);
  });
  test('sing-box JSON requires a usable outbound endpoint', () {
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.singBox, '{"outbounds":[{"type":"hysteria2"}]}'), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.singBox,
      '{"outbounds":[{"type":"hysteria2","server":"vpn.example.org","server_port":443}]}'), isTrue);
  });
  test('WireGuard and AmneziaWG validate distinct profile shapes', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final wg = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final awg = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\nJc = 4\nS1 = 20\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.wireGuard, wg), isTrue);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.amneziaWg, wg), isFalse);
    expect(KingSixProtocolConfigValidator.validate(KingSixProtocol.amneziaWg, awg), isTrue);
  });
  test('protocol normalizer rejects oversized raw input before parsing', () {
    final oversized = List<String>.filled(1024 * 1024 + 1, ' ').join();
    expect(
      KingSixProtocolConfigNormalizer.normalize(
        KingSixProtocol.wireGuard,
        oversized,
      ),
      isNull,
    );
    expect(
      KingSixProtocolConfigValidator.validate(
        KingSixProtocol.hysteria2,
        oversized,
      ),
      isFalse,
    );
  });
  test('WireGuard profile becomes native IPC with hex keys and interface metadata', () {
    final privateKey = base64Encode(List<int>.generate(32, (i) => i));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final psk = base64Encode(List<int>.filled(32, 3));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 1.1.1.1, example.org\nMTU = 1380\nTable = off\nFwMark = 51820\n[Peer]\nPublicKey = $publicKey\nPresharedKey = $psk\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::1]:51820\nPersistentKeepalive = 25\n';
    final normalized = KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard, profile);
    expect(normalized?.kind, 'amneziawg_go_profile_bundle');
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    expect(bundle['protocol'], 'wireguard');
    expect((bundle['interface'] as Map)['addresses'], ['10.8.0.2/32', 'fd00::2/128']);
    expect((bundle['interface'] as Map)['dns'], ['1.1.1.1', 'example.org']);
    expect((bundle['interface'] as Map)['mtu'], 1380);
    expect((bundle['interface'] as Map)['table'], 'off');
    expect((bundle['interface'] as Map)['fwmark'], 51820);
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('private_key=00010203'));
    expect(ipc, contains('public_key=09090909'));
    expect(ipc, contains('preshared_key=03030303'));
    expect(ipc, contains('allowed_ip=0.0.0.0/0'));
    expect(ipc, contains('allowed_ip=::/0'));
    expect(ipc, contains('persistent_keepalive_interval=25'));
  });
  test('AmneziaWG extension values are serialized and bounded', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nH1 = 123456\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final normalized = KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg, profile);
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    expect(bundle['protocol'], 'amneziawg');
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('jc=4'));
    expect(ipc, contains('jmin=40'));
    expect(ipc, contains('jmax=70'));
    expect(ipc, contains('s1=20'));
    expect(ipc, contains('h1=123456'));
  });
  test('unsupported WireGuard hooks and malformed peer ranges are rejected', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final base = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nPostUp = arbitrary-command')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nJc = 65536')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nJc = 4\nJmin = 80\nJmax = 20')), isNull);
  });
  test('WireGuard profile normalizes to native IPC and shared TUN metadata', () {
    final privateKey = base64Encode(List<int>.generate(32, (i) => i));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final psk = base64Encode(List<int>.filled(32, 3));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 1.1.1.1, example.org\nMTU = 1380\n[Peer]\nPublicKey = $publicKey\nPresharedKey = $psk\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::1]:51820\nPersistentKeepalive = 25\n';
    final normalized = KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard, profile);
    expect(normalized?.kind, 'amneziawg_go_profile_bundle');
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    expect(bundle['protocol'], 'wireguard');
    expect((bundle['interface'] as Map)['addresses'], ['10.8.0.2/32', 'fd00::2/128']);
    expect((bundle['interface'] as Map)['dns'], ['1.1.1.1', 'example.org']);
    expect((bundle['interface'] as Map)['mtu'], 1380);
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('private_key=00010203'));
    expect(ipc, contains('public_key=09090909'));
    expect(ipc, contains('preshared_key=03030303'));
    expect(ipc, contains('allowed_ip=0.0.0.0/0'));
    expect(ipc, contains('allowed_ip=::/0'));
    expect(ipc, contains('persistent_keepalive_interval=25'));
  });
  test('WireGuard supports explicit keepalive off without dropping peer data', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\nPersistentKeepalive = off\n';
    final normalized = KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard, profile);
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    expect(bundle['ipc'], contains('persistent_keepalive_interval=0'));
  });
  test('AmneziaWG extension values survive native IPC normalization', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nH1 = 123456\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final normalized = KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg, profile);
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    expect(bundle['protocol'], 'amneziawg');
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('jc=4'));
    expect(ipc, contains('jmin=40'));
    expect(ipc, contains('jmax=70'));
    expect(ipc, contains('s1=20'));
    expect(ipc, contains('h1=123456'));
  });
  test('AmneziaWG 3.x preserves signatures, header protection, ranges and flags', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final headerKey = base64Encode(List<int>.filled(32, 0xab));
    final profile = '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 12
S2 = 13
S3 = 14
S4 = 15
H1 = 123456-123460
I1 = <b 0xd100000001><r 3>
HeaderProtectionKey = $headerKey
ContentPaddingAddition = 8-16
RekeyAfterTime = 60-90
RekeyTimeout = 5-10
RejectAfterTime = 120-180
KeepaliveTimeout = 15-30
MaxHandshakeAttempts = 3-5
RandomTrailers = true
DisableCookies = false
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:51820
''';
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.amneziaWg, profile);
    expect(normalized, isNotNull);
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('h1=123456-123460'));
    expect(ipc, contains('i1=<b 0xd100000001><r 3>'));
    expect(ipc, contains('header_protection_key=abababababababababababababababababababababababababababababababab'));
    expect(ipc, contains('content_padding_addition=8-16'));
    expect(ipc, contains('rekey_after_time=60-90'));
    expect(ipc, contains('rekey_timeout=5-10'));
    expect(ipc, contains('reject_after_time=120-180'));
    expect(ipc, contains('keepalive_timeout=15-30'));
    expect(ipc, contains('max_handshake_attempts=3-5'));
    expect(ipc, contains('random_trailers=true'));
    expect(ipc, contains('disable_cookies=false'));
    expect(ipc.indexOf('i1=') < ipc.indexOf('public_key='), isTrue);
  });
  test('AmneziaWG 3.x rejects malformed signature chains and header protection prerequisites', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final base = '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
S1 = 12
S2 = 12
S3 = 12
S4 = 12
I1 = <b 0xd100000001>
HeaderProtectionKey = ${base64Encode(List<int>.filled(32, 0xab))}
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:51820
''';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('<b', '<unknown')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('S4 = 12', 'S4 = 11')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('HeaderProtectionKey = ', 'HeaderProtectionKey = invalid-')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('S1 = 12', 'S1 = 4294967296')), isNull);
  });
  test('unsupported shell hooks and malformed AmneziaWG ranges are rejected', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final base = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nPostUp = arbitrary-command')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nJc = 65536')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.amneziaWg,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32\nJc = 4\nJmin = 80\nJmax = 20')), isNull);
  });
  test('WireGuard endpoint validation rejects malformed hosts and ports', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final base = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('vpn.example.org:51820', 'bad..host:51820')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('vpn.example.org:51820', '-bad.host:51820')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('vpn.example.org:51820', 'vpn.example.org:0')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('vpn.example.org:51820', '[2001:db8::1]:51820')), isNotNull);
  });
  test('native driver receives the structured WireGuard bridge bundle', () async {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final driver = _FakeDriver();
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.wireGuard,
      configuration: profile, driver: driver);
    expect((await adapter.connect()).trafficVerified, isTrue);
    final bundle = jsonDecode(driver.lastConfiguration!) as Map<String, dynamic>;
    expect(bundle['format'], 'king_amneziawg_profile_v1');
    expect(bundle['protocol'], 'wireguard');
  });
  test('connect and disconnect are serialized to prevent a live tunnel after stop', () async {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final driver = _FakeDriver();
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.wireGuard,
      configuration: profile, driver: driver);
    final connecting = adapter.connect();
    final disconnecting = adapter.disconnect();
    final result = await connecting;
    await disconnecting;
    expect(result.trafficVerified, isTrue);
    expect(adapter.state, KingProtocolRuntimeState.stopped);
    expect(driver.starts, 1);
    expect(driver.verifications, 1);
    expect(driver.stops, 1);
  });
  test('failed cleanup is not duplicated and can be retried by disconnect', () async {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.org:51820
''';
    final driver = _StopFailOnceDriver();
    final adapter = KingSixProtocolRuntimeAdapter(
      protocol: KingSixProtocol.wireGuard,
      configuration: profile,
      driver: driver,
    );

    final result = await adapter.connect();
    expect(result.trafficVerified, isFalse);
    expect(adapter.state, KingProtocolRuntimeState.failed);
    expect(driver.stops, 1, reason: 'connect must not retry a failed stop implicitly');

    await adapter.disconnect();
    expect(driver.stops, 2, reason: 'disconnect provides an explicit cleanup retry');
    expect(adapter.state, KingProtocolRuntimeState.stopped);
  });

  test('failed native start still attempts cleanup for partially allocated resources', () async {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    final driver = _FakeDriver(startResult: false);
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.wireGuard,
      configuration: profile, driver: driver);
    final result = await adapter.connect();
    expect(result.trafficVerified, isFalse);
    expect(adapter.state, KingProtocolRuntimeState.failed);
    expect(driver.stops, 1);
    expect(driver.verifications, 0);
  });
  test('missing native driver fails closed', () async {
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.hysteria2,
      configuration: 'hy2://secret@example.org:443');
    final result = await adapter.connect();
    expect(result.started, isFalse);
    expect(result.trafficVerified, isFalse);
    expect(result.state, KingProtocolRuntimeState.unavailable);
  });
  test('runtime driver receives normalized sing-box payload for Hysteria2', () async {
    final driver = _FakeDriver();
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.hysteria2,
      configuration: 'hy2://token@example.org:443?sni=edge.example.org', driver: driver);
    expect((await adapter.connect()).trafficVerified, isTrue);
    final nativeConfig = jsonDecode(driver.lastConfiguration!) as Map<String, dynamic>;
    expect((nativeConfig['outbounds'] as List).single['type'], 'hysteria2');
  });
  test('unsupported URI options are invalid before native start and diagnostics', () async {
    final driver = _FakeDriver();
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.hysteria2,
      configuration: 'hy2://token@example.org:443?pinSHA256=abc', driver: driver);
    expect(adapter.configurationValid, isFalse);
    final result = await adapter.connect();
    expect(result.detail, 'invalid_or_incompatible_configuration');
    expect(driver.starts, 0);
  });
  test('adapter requires actual tunnel traffic evidence after native start', () async {
    final driver = _FakeDriver(trafficResult: false);
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.shadowsocks,
      configuration: 'ss://YWVzLTI1Ni1nY206c2VjcmV0@example.org:8388', driver: driver);
    final result = await adapter.connect();
    expect(result.started, isTrue);
    expect(result.trafficVerified, isFalse);
    expect(result.state, KingProtocolRuntimeState.failed);
    expect(driver.starts, 1);
    expect(driver.verifications, 1);
    expect(driver.stops, 1);
  });
  test('verified start and disconnect delegate to injected native driver', () async {
    final driver = _FakeDriver();
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.hysteria2,
      configuration: 'hy2://secret@example.org:443', driver: driver);
    final result = await adapter.connect();
    expect(result.trafficVerified, isTrue);
    expect(adapter.state, KingProtocolRuntimeState.verified);
    await adapter.disconnect();
    expect(adapter.state, KingProtocolRuntimeState.stopped);
    expect(driver.stops, 1);
  });
  test('a verified adapter rechecks live traffic before reusing its native session', () async {
    final driver = _FakeDriver(
      verificationSequence: <bool>[true, false, true],
    );
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.shadowsocks,
      configuration: 'ss://YWVzLTI1Ni1nY206c2VjcmV0@example.org:8388', driver: driver);
    expect((await adapter.connect()).trafficVerified, isTrue);
    final second = await adapter.connect();
    expect(second.detail, 'real_tunnel_traffic_verified');
    expect(second.started, isTrue);
    expect(second.trafficVerified, isTrue);
    expect(driver.verifications, 3);
    expect(driver.starts, 2);
    expect(driver.stops, 1);
  });
  test('diagnostics never expose credentials or private keys', () {
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.hysteria2,
      configuration: 'hy2://very-secret-token@example.org:443');
    final diagnostic = adapter.diagnosticSnapshot().toString();
    expect(diagnostic, isNot(contains('very-secret-token')));
    expect(diagnostic, contains('nativeDriverAttached'));
  });
  test('adapter diagnostic assigns lifecycle ownership to the universal engine', () {
    final adapter = KingSixProtocolRuntimeAdapter(protocol: KingSixProtocol.xray,
      configuration: 'vless://uuid@example.org:443');
    expect(adapter.diagnosticSnapshot()['lifecycleOwner'], 'king_universal');
  });
  test('WireGuard preserves repeated list directives and uppercase hexadecimal FwMark', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final profile = '''
[Interface]
PrivateKey = $privateKey
Address = 10.0.0.2/32
Address = fd00::2/128
DNS = 1.1.1.1
DNS = 8.8.8.8
FwMark = 0XCA6C
[Peer]
PublicKey = $publicKey
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
Endpoint = vpn.example.org:51820
''';
    final normalized = KingSixProtocolConfigNormalizer.normalize(
      KingSixProtocol.wireGuard, profile);
    final bundle = jsonDecode(normalized!.payload) as Map<String, dynamic>;
    final interface = bundle['interface'] as Map<String, dynamic>;
    expect(interface['addresses'], ['10.0.0.2/32', 'fd00::2/128']);
    expect(interface['dns'], ['1.1.1.1', '8.8.8.8']);
    expect(interface['fwmark'], 51820);
    final ipc = bundle['ipc'] as String;
    expect(ipc, contains('allowed_ip=0.0.0.0/0'));
    expect(ipc, contains('allowed_ip=::/0'));
  });

  test('WireGuard rejects empty list members and malformed dotted numeric hosts', () {
    final privateKey = base64Encode(List<int>.filled(32, 7));
    final publicKey = base64Encode(List<int>.filled(32, 9));
    final base = '[Interface]\nPrivateKey = $privateKey\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = $publicKey\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n';
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('Address = 10.0.0.2/32', 'Address = 10.0.0.2/32,,fd00::2/128')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('DNS = 1.1.1.1', 'DNS = 1.1.1.1,,8.8.8.8')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('AllowedIPs = 0.0.0.0/0', 'AllowedIPs = 0.0.0.0/0,,::/0')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('vpn.example.org:51820', '999.999.999.999:51820')), isNull);
    expect(KingSixProtocolConfigNormalizer.normalize(KingSixProtocol.wireGuard,
      base.replaceFirst('DNS = 1.1.1.1', 'DNS = 999.999.999.999')), isNull);
  });


  test('Android Xray driver controls the existing service and requires tunnel evidence', () async {
    final calls = <String>[];
    var active = false;
    var probed = false;
    final driver = KingAndroidXrayNativeDriver(
      invokeVpn: (method, arguments) async {
        calls.add(method);
        if (method == 'start') {
          expect(arguments['config'], '{"outbounds":[{"protocol":"freedom"}]}');
          expect(arguments['attempt'], 1);
        }
        if (method == 'stop') active = false;
        return true;
      },
      vpnActive: () async => active,
      serviceRunning: () async => active,
      trafficProbe: () async {
        probed = true;
        return true;
      },
      startupTimeout: const Duration(seconds: 1),
    );

    expect(await driver.supportedCapabilities(), contains('xray_core'));
    expect(await driver.start('{"outbounds":[{"protocol":"freedom"}]}'), isTrue);
    expect(probed, isFalse);
    active = true;
    expect(await driver.verifyTunnelTraffic(), isTrue);
    expect(probed, isTrue);
    await driver.stop();
    expect(calls, ['start', 'stop']);
  });


  test('Android Xray driver rejects share links instead of passing them as native JSON', () async {
    var starts = 0;
    final driver = KingAndroidXrayNativeDriver(
      invokeVpn: (method, arguments) async {
        if (method == 'start') starts++;
        return true;
      },
      vpnActive: () async => true,
      trafficProbe: () async => true,
    );
    expect(
      await driver.start('vless://00000000-0000-0000-0000-000000000000@example.org:443'),
      isFalse,
    );
    expect(starts, 0);
  });

  test('Android Xray driver fails closed without an active VPN transport', () async {
    final driver = KingAndroidXrayNativeDriver(
      invokeVpn: (method, arguments) async => true,
      vpnActive: () async => false,
      trafficProbe: () async => true,
      startupTimeout: Duration.zero,
    );
    expect(await driver.verifyTunnelTraffic(), isFalse);
  });

  test('Android Xray runtime factory binds the real Android driver', () {
    final adapter = KingProtocolRuntimeFactory.androidXray(
      configuration: '{"outbounds":[{"protocol":"freedom"}]}',
    );
    expect(adapter.id, 'xray');
    expect(adapter.configurationValid, isTrue);
    expect(adapter.diagnosticSnapshot()['nativeDriverAttached'], isTrue);
  });

}
