import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_capability_registry.dart';
import 'package:king_vpn/king_auto_switch.dart';
import 'package:king_vpn/king_network_engines.dart';
void main(){
 group('KING capability registry evidence contract',(){
  test('stable IDs and aliases resolve',(){
   final r=KingCapabilityRegistry();final ids=r.all.map((e)=>e.id).toList();
   expect(ids.toSet(),hasLength(ids.length));
   expect(r['sni-preservation']?.id,'tls.sni_host_preservation');
   expect(r['net-melli-detection']?.id,'network.global_domestic_evidence');
  });
  test('configuration alone cannot be VERIFIED',(){
   final r=KingCapabilityRegistry();
   expect(()=>r.register(const KingCapabilityDescriptor(id:'test.fake',name:'Fake',category:'test',
    description:'No evidence',owner:'test',status:KingCapabilityStatus.verified,
    securityClass:KingCapabilitySecurityClass.standard,
    evidence:KingCapabilityEvidence(configurationApplied:true))),throwsArgumentError);
  });
  test('VERIFIED requires runtime, traffic, leak checks and traceable evidence',(){
   const e=KingCapabilityEvidence(configurationApplied:true,runtimeObserved:true,tunnelTrafficVerified:true,
    dnsLeakCheckPassed:true,ipLeakCheckPassed:true,testReference:'device-lab-run-001');
   expect(e.supportsVerification,isFalse);
   final complete=KingCapabilityEvidence(configurationApplied:true,runtimeObserved:true,tunnelTrafficVerified:true,
    dnsLeakCheckPassed:true,ipLeakCheckPassed:true,testReference:'device-lab-run-001',
    observedAt:DateTime.utc(2026,12,2));
   expect(complete.supportsVerification,isTrue);
  });
  test('duplicate IDs and alias collisions are rejected',(){
   final r=KingCapabilityRegistry();
   const d=KingCapabilityDescriptor(id:'custom.one',name:'One',category:'test',description:'x',
    owner:'test',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,
    aliases:['custom-alias']);
   r.register(d);expect(()=>r.register(d),throwsArgumentError);
   expect(()=>r.register(const KingCapabilityDescriptor(id:'custom.two',name:'Two',category:'test',
    description:'x',owner:'test',status:KingCapabilityStatus.pending,
    securityClass:KingCapabilitySecurityClass.standard,aliases:['custom-alias'])),throwsArgumentError);
  });
 });
 group('single unified runtime',(){
  test('one lifecycle controller owns all adapter integrations',(){
   final e=KingUnifiedEngine(adapters:const [],catalog:KingNetworkEngineCatalog());
   expect(e.lifecycleOwnerCount,1);expect(e.registeredAdapterIds,isEmpty);
   expect(e.capabilities['ech-preservation']?.status,KingCapabilityStatus.supported);
  test('duplicate IDs, ID-to-alias collisions and alias collisions are rejected',(){
   final r=KingCapabilityRegistry();
   const d=KingCapabilityDescriptor(id:'custom.one',name:'One',category:'test',description:'x',
    owner:'test',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,
    aliases:['custom-alias']);
   r.register(d);expect(()=>r.register(d),throwsArgumentError);
   expect(()=>r.register(const KingCapabilityDescriptor(id:'custom.two',name:'Two',category:'test',
    description:'x',owner:'test',status:KingCapabilityStatus.pending,
    securityClass:KingCapabilitySecurityClass.standard,aliases:['custom-alias'])),throwsArgumentError);
   expect(()=>r.register(const KingCapabilityDescriptor(id:'custom-alias',name:'Collision',category:'test',
    description:'x',owner:'test',status:KingCapabilityStatus.pending,
    securityClass:KingCapabilitySecurityClass.standard)),throwsArgumentError);
  });
  test('aliases resolve case-insensitively and updates are atomic',(){
   final r=KingCapabilityRegistry();
   expect(r['SNI-PRESERVATION']?.id,'tls.sni_host_preservation');
   const replacement=KingCapabilityDescriptor(id:'tls.sni_host_preservation',name:'SNI',category:'tls',
    description:'updated',owner:'test',status:KingCapabilityStatus.pending,
    securityClass:KingCapabilitySecurityClass.standard,aliases:['replacement-alias']);
   r.update(replacement);
   expect(r['sni-preservation'],isNull);
   expect(r['REPLACEMENT-ALIAS']?.id,'tls.sni_host_preservation');
  });
  test('master catalog covers source modes, DNS, route, TLS and adapter gaps',(){
   final r=KingCapabilityRegistry();
   for(final id in ['source.online_catalog','source.offline_store','source.personal_server',
    'source.personal_folder_discovery','dns.doh_compatibility','dns.dot_compatibility',
    'route.dynamic_mtu_discovery','route.per_app_routing','tls.http3_quic_compatibility',
    'adapter.masque','dpi.packet_confusion_simulation']){
    expect(r[id],isNotNull,reason:'Missing capability $id');
   }
   expect(r['adapter.masque']?.status,KingCapabilityStatus.unsupported);
   expect(r['dpi.packet_confusion_simulation']?.securityClass,
    KingCapabilitySecurityClass.isolatedLabOnly);
  });
  });
 });
}