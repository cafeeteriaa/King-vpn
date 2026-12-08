import 'package:flutter_test/flutter_test.dart';
import '../lib/main.dart' as app;

void main() {
  group('KingConfigTransformationProfile TCP congestion aliases', () {
    test('accepts Dart camelCase input and serializes canonical Xray key', () {
      final profile = app.KingConfigTransformationProfile.fromJson({
        'tcpCongestion': 'bbr',
      });

      expect(profile.tcpCongestion, 'bbr');
      expect(profile.extensionFields, isNot(contains('tcpCongestion')));
      expect(profile.toJson()['tcpcongestion'], 'bbr');
    });

    test('continues accepting the existing serialized tcpcongestion key', () {
      final profile = app.KingConfigTransformationProfile.fromJson({
        'tcpcongestion': 'cubic',
      });

      expect(profile.tcpCongestion, 'cubic');
      expect(profile.extensionFields, isNot(contains('tcpcongestion')));
      expect(profile.toJson()['tcpcongestion'], 'cubic');
    });

    test('prefers the canonical serialized key when both aliases are present', () {
      final profile = app.KingConfigTransformationProfile.fromJson({
        'tcpcongestion': 'bbr',
        'tcpCongestion': 'cubic',
      });

      expect(profile.tcpCongestion, 'bbr');
      expect(profile.extensionFields, isEmpty);
    });
  });
}
