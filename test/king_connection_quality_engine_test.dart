import 'package:flutter_test/flutter_test.dart';
import '../lib/king_connection_quality_engine.dart';
void main() {
  final now = DateTime.utc(2026, 12, 7, 12);
  KingConnectionQualitySample sample({
    String coreId='xray', double throughput=80, double download=70, double upload=10,
    double latency=40, double loss=0, double jitter=4, double stability=99,
    double dns=100, double reliability=99, bool completed=true, DateTime? observedAt,
  }) => KingConnectionQualitySample(
    coreId:coreId, observedAt:observedAt??now, measurementWindow:const Duration(seconds:15),
    throughputMbps:throughput, downloadMbps:download, uploadMbps:upload,
    latencyMs:latency, packetLossPercent:loss, jitterMs:jitter,
    stabilityPercent:stability, dnsSuccessPercent:dns,
    transportReliabilityPercent:reliability, transferProbeCompleted:completed,
  );
  test('scores measured throughput and all quality dimensions', () {
    final r=KingConnectionQualityEngine.evaluate(sample(),now:now);
    expect(r.status,KingConnectionQualityEngine.measured); expect(r.score,greaterThan(0));
    expect(r.normalizedMetrics.keys,contains('throughput'));
  });
  test('ping-only or incomplete transfer remains pending', () {
    final r=KingConnectionQualityEngine.evaluate(sample(completed:false),now:now);
    expect(r.status,KingConnectionQualityEngine.pending); expect(r.score,0);
  });
  test('stale measurements remain pending', () {
    final r=KingConnectionQualityEngine.evaluate(sample(observedAt:now.subtract(const Duration(minutes:5))),now:now);
    expect(r.status,KingConnectionQualityEngine.pending);
  });
  test('strict baseline rejects any throughput decrease', () {
    final r=KingConnectionQualityEngine.evaluate(sample(throughput:79.99),baseline:sample(),now:now);
    expect(r.status,KingConnectionQualityEngine.regressed); expect(r.regressions,contains('throughputMbps'));
    expect(r.accepted,isFalse);
  });
  test('strict baseline detects latency loss and stability regressions', () {
    final r=KingConnectionQualityEngine.evaluate(sample(latency:41,loss:.1,stability:98.9),baseline:sample(),now:now);
    expect(r.regressions,containsAll(['latencyMs','packetLossPercent','stabilityPercent']));
  });
  test('equal metrics pass strict no-regression gate', () {
    final r=KingConnectionQualityEngine.evaluate(sample(),baseline:sample(),now:now);
    expect(r.accepted,isTrue); expect(r.regressions,isEmpty);
  });
  test('rejects invalid percentages and impossible directional rates', () {
    expect(KingConnectionQualityEngine.evaluate(sample(loss:101),now:now).status,KingConnectionQualityEngine.invalid);
    expect(KingConnectionQualityEngine.evaluate(sample(throughput:10,download:20),now:now).status,KingConnectionQualityEngine.invalid);
  });
  test('baseline must belong to same core', () {
    final r=KingConnectionQualityEngine.evaluate(sample(coreId:'wireguard'),baseline:sample(coreId:'xray'),now:now);
    expect(r.findings,isNotEmpty); expect(r.regressions,isEmpty);
  });
  test('invalid or stale baseline cannot pass no-regression gate', () {
    final r=KingConnectionQualityEngine.evaluate(
      sample(), baseline:sample(observedAt:now.subtract(const Duration(minutes:5))),
      now:now);
    expect(r.status,KingConnectionQualityEngine.pending);
    expect(r.accepted,isFalse);
  });


  test('catalog aliases resolve to the canonical seven-core identifiers', () {
    const aliases = <String, String>{
      'sing_box': 'sing-box',
      'singbox': 'sing-box',
      'amnezia-wg': 'amneziawg',
      'amnezia_wg': 'amneziawg',
      'hysteria-2': 'hysteria2',
      'hysteria_2': 'hysteria2',
      'wire-guard': 'wireguard',
      'shadowsocks-libev': 'shadowsocks',
      'nth-link': 'nthlink',
    };
    for (final entry in aliases.entries) {
      expect(KingConnectionQualityEngine.canonicalCoreId(entry.key),
          entry.value, reason: entry.key);
      expect(KingConnectionQualityEngine.evaluate(
        sample(coreId: entry.key), now: now,
      ).status, KingConnectionQualityEngine.measured, reason: entry.key);
    }
  });

  test('official core families are recognized', () {
    for(final core in const ['xray','sing-box','amneziawg','nthlink','leaf','hysteria2','wireguard','shadowsocks']) {
      expect(KingConnectionQualityEngine.evaluate(sample(coreId:core),now:now).status,KingConnectionQualityEngine.measured,reason:core);
    }
  });
}
