import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../lib/own_vpn.dart';

const MethodChannel channel = MethodChannel('king/vpn');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
  });

  test('returns the native procfs snapshot without rewriting its evidence', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'resources');
      return <String, Object>{
        'available': true,
        'observedAtMs': 123456,
        'cpuPercent': 12.5,
        'cpuValid': true,
        'cpuIntervalMs': 1000,
        'cpuIntervalValid': true,
        'rssKb': 98765,
        'ramRssKb': 98765,
        'rssValid': true,
        'ramRssValid': true,
      };
    });

    final snapshot = await ownVpnResourceSnapshot();
    expect(snapshot['available'], true);
    expect(snapshot['observedAtMs'], 123456);
    expect(snapshot['cpuPercent'], 12.5);
    expect(snapshot['cpuValid'], true);
    expect(snapshot['cpuIntervalMs'], 1000);
    expect(snapshot['cpuIntervalValid'], true);
    expect(snapshot['rssKb'], 98765);
    expect(snapshot['ramRssKb'], 98765);
    expect(snapshot['rssValid'], true);
    expect(snapshot['ramRssValid'], true);
  });

  test('unavailable native service is not represented as zero usage', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'resources');
      return null;
    });

    final snapshot = await ownVpnResourceSnapshot();
    expect(snapshot, <String, dynamic>{'available': false});
    expect(snapshot.containsKey('cpuPercent'), false);
    expect(snapshot.containsKey('cpuIntervalMs'), false);
    expect(snapshot.containsKey('cpuIntervalValid'), false);
    expect(snapshot.containsKey('rssKb'), false);
    expect(snapshot.containsKey('ramRssKb'), false);
  });
}
