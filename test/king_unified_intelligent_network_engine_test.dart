import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_auto_switch.dart';
import 'package:king_vpn/king_unified_intelligent_network_engine.dart';

class _Probe implements KingNetworkPhaseProbe {
  _Probe(this.phase,this.fn);
  @override final KingScanPhase phase;
  final Future<KingPhaseEvidence> Function(KingPhaseContext) fn;
  @override int get priority=>50;
  @override bool get requiresHeavyResources=>false;
  @override Future<KingPhaseEvidence> execute(KingPhaseContext c)=>fn(c);
}
KingPhaseEvidence _ev(KingScanPhase p,{bool traffic=false,Map<String,Object?> metadata=const{}})=>KingPhaseEvidence(phase:p,state:KingEvidenceState.verified,observedAt:DateTime.utc(2026,12,2),realTrafficVerified:traffic,confidence:.9,metadata:metadata);

void main(){
 group('KING unified intelligent network engine',(){
  test('uses the existing single lifecycle/TUN owner',(){
   final e=KingUnifiedIntelligentNetworkEngine(lifecycle:KingUnifiedEngine(adapters:const[]),probes:const[]);
   expect(e.lifecycleOwnerCount,1);
   expect(e.registeredProbeCount,0);
  });
  test('central queue serializes and deduplicates',()async{
   final m=KingCentralExecutionResourceManager();var calls=0;var active=0;var maxActive=0;
   Future<int> work()async{calls++;active++;if(active>maxActive)maxActive=active;await Future<void>.delayed(const Duration(milliseconds:4));active--;return 9;}
   final a=m.submit<int>(key:'same',task:work);final b=m.submit<int>(key:'same',task:work);final c=m.submit<int>(key:'next',task:work);
   expect(await a,9);expect(await b,9);expect(await c,9);expect(calls,2);expect(maxActive,1);await m.close();
  });
  test('Net Melli classification needs independent samples',(){
   const one=KingNetMelliReachability(domesticSuccesses:1,domesticAttempts:1,internationalSuccesses:0,internationalAttempts:1,httpsDataTransferObserved:false);
   const multi=KingNetMelliReachability(domesticSuccesses:3,domesticAttempts:3,internationalSuccesses:0,internationalAttempts:3,httpsDataTransferObserved:false);
   expect(one.verdict,KingNetworkVerdict.uncertain);expect(multi.verdict,KingNetworkVerdict.partiallyRestricted);
  });
  test('global scoring discounts results without real data-plane traffic',(){
   const a=KingGlobalPerformance(downloadBytesPerSecond:12000000,uploadBytesPerSecond:3000000,latency:Duration(milliseconds:30),packetLossPercent:0,stability:.99,ipv4Healthy:true,ipv6Healthy:true,dnsHealthy:true,transportReliable:true,realTrafficVerified:true);
   const b=KingGlobalPerformance(downloadBytesPerSecond:12000000,uploadBytesPerSecond:3000000,latency:Duration(milliseconds:30),packetLossPercent:0,stability:.99,ipv4Healthy:true,ipv6Healthy:true,dnsHealthy:true,transportReliable:true,realTrafficVerified:false);
   expect(b.score,lessThan(a.score));
  });
  test('nineteen-phase pipeline records real transport evidence',()async{
   final order=<KingScanPhase>[];
   final reach=KingNetMelliReachability(domesticSuccesses:3,domesticAttempts:3,internationalSuccesses:0,internationalAttempts:3,httpsDataTransferObserved:false);
   final probes=[
    _Probe(KingScanPhase.networkDetection,(c)async{order.add(c.phase);return _ev(c.phase);}),
    _Probe(KingScanPhase.domesticInternationalReachability,(c)async{order.add(c.phase);return _ev(c.phase,metadata:{'reachability':reach});}),
    _Probe(KingScanPhase.realTransportVerification,(c)async{order.add(c.phase);return _ev(c.phase,traffic:true);}),
   ];
   final e=KingUnifiedIntelligentNetworkEngine(lifecycle:KingUnifiedEngine(adapters:const[]),probes:probes);
   final r=await e.scan(sessionId:'s1',policy:const KingScanPolicy(networkPolicy:KingNetworkPolicy.netMelli,category:KingConnectionCategory.vpn,sourceKind:KingSourceKind.online,modeId:'smart-connect'));
   expect(order,[KingScanPhase.networkDetection,KingScanPhase.domesticInternationalReachability,KingScanPhase.realTransportVerification]);
   expect(r.verdict,KingNetworkVerdict.partiallyRestricted);expect(r.hasVerifiedRealTraffic,isTrue);expect(r.evidence,hasLength(3));await e.dispose();
  });
  test('routing data is operational only with explicit infrastructure authorization',(){
   final t=KingRoutingTelemetry(source:'carrier',authorizedInfrastructure:false,observedAt:DateTime.utc(2026,12,2));
   expect(t.operationallyUsable,isFalse);
  });
  test('single transient failure never authorizes resource deletion',(){
   final r=KingNetworkResourceRecord(id:'r',kind:'tcp',state:KingEvidenceState.discovered,firstSeenAt:DateTime.utc(2026),lastTestedAt:DateTime.utc(2026),policyIdentity:'p');
   final failed=r.append(KingPhaseEvidence(phase:KingScanPhase.tcpPortIntelligence,state:KingEvidenceState.temporarilyFailed,observedAt:DateTime.utc(2026,12,2)));
   expect(failed.eligibleForDeletion,isFalse);
  });
  test('online and offline source policies have separate identities',(){
   const a=KingScanPolicy(networkPolicy:KingNetworkPolicy.globalInternet,category:KingConnectionCategory.vpn,sourceKind:KingSourceKind.online,modeId:'m');
   const b=KingScanPolicy(networkPolicy:KingNetworkPolicy.globalInternet,category:KingConnectionCategory.vpn,sourceKind:KingSourceKind.offline,modeId:'m');
   expect(a.identity,isNot(b.identity));
  });
 });
}
