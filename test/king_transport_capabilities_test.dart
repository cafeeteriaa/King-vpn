import 'dart:async';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import '../lib/king_transport_capabilities.dart';
import '../lib/king_dpi_advanced_models.dart';

void main() {
  group('KING transport capability inventory', () {
    test('master registry has stable unique IDs and broad category coverage', () {
      final ids = kingTransportCapabilities.map((item) => item.id).toList();
      expect(ids, everyElement(isNotEmpty));
      expect(ids.toSet(), hasLength(ids.length));
      expect(kingTransportCapabilities.length, greaterThanOrEqualTo(300));
      final categories = kingTransportCapabilities
          .map((item) => item.category ?? item.layer).toSet();
      expect(categories, containsAll([
        'traffic', 'tls', 'reality', 'config', 'transport', 'dns',
        'reference', 'encapsulation', 'smart', 'security',
      ]));
    });

    test('every master registry record serializes the full metadata contract', () {
      for (final item in kingTransportCapabilities) {
        final metadata = item.toMetadataJson();
        expect(metadata.keys, containsAll([
          'capabilityId', 'displayName', 'category', 'description',
          'existingEngine', 'adapter', 'supportedCore', 'supportedVersion',
          'supportedPlatforms', 'requiredParameters', 'defaultConfiguration',
          'compatibilityRules', 'resourceRequirements', 'securityClassification',
          'runtimeStatus', 'testStatus', 'evidence', 'failureReason',
          'recoveryStrategy', 'deprecationInformation', 'aliases',
        ]), reason: item.id);
        expect(metadata['capabilityId'], item.id);
        expect(metadata['evidence'], isNotEmpty);
      }
    });

    test('metadata contract preserves evidence boundaries and unassessed fields', () {
      const item = KingTransportCapability(
        'metadata_contract_test', 'Metadata Contract', 'test-layer',
        KingTransportState.supported, 'Structural support only; runtime not verified.',
        category: 'transport',
        description: 'Contract serialization regression fixture.',
        existingEngine: 'Existing engine',
        adapter: 'Existing adapter',
        supportedCore: 'Xray',
        supportedVersion: null,
        supportedPlatforms: ['android'],
        requiredParameters: ['server', 'port'],
        compatibilityRules: ['No new VPN core'],
        resourceRequirements: 'Low; no persistent worker',
        securityClassification: 'standard-transport',
        testStatus: 'unit-test-fixture',
        recoveryStrategy: 'Retain previous config on validation failure',
        aliases: ['metadata-contract-test'],
      );
      final json = item.toMetadataJson();
      expect(json['capabilityId'], 'metadata_contract_test');
      expect(json['displayName'], 'Metadata Contract');
      expect(json['category'], 'transport');
      expect(json['existingEngine'], 'Existing engine');
      expect(json['adapter'], 'Existing adapter');
      expect(json['supportedCore'], 'Xray');
      expect(json['supportedVersion'], isNull);
      expect(json['supportedPlatforms'], ['android']);
      expect(json['requiredParameters'], ['server', 'port']);
      expect(json['runtimeStatus'], 'SUPPORTED');
      expect(json['testStatus'], 'unit-test-fixture');
      expect(json['evidence'], contains('Structural support only'));
      expect(json['failureReason'], isNull);
      expect(json['deprecationInformation'], isNull);
      expect(json['aliases'], ['metadata-contract-test']);
      expect(json.containsKey('defaultConfiguration'), isTrue);
    });

    test('registry metadata only names a core/version when backed by the pinned plugin', () {
      for (final item in kingTransportCapabilities) {
        final metadata = item.toMetadataJson();
        expect(metadata['capabilityId'], item.id);
        expect(metadata['displayName'], item.label);
        expect(metadata['runtimeStatus'], item.state.statusName);
        if (item.id == 'reality_parameter_preservation') {
          expect(metadata['supportedCore'], 'Xray');
          expect(metadata['supportedVersion'], '26.9.9');
          expect(metadata['supportedPlatforms'], ['android']);
        } else {
          expect(metadata['supportedCore'], isNull,
              reason: 'Unassessed core must remain unknown for ${item.id}');
          expect(metadata['supportedVersion'], isNull,
              reason: 'Unassessed version must remain unknown for ${item.id}');
        }
      }
    });

    test('exposes every owner-defined lifecycle state', () {
      expect(KingTransportState.values.map((state) => state.statusName), containsAll([
        'SUPPORTED', 'APPLIED', 'VERIFIED', 'UNSUPPORTED', 'INVALID',
        'NOT_APPLIED', 'PENDING', 'DEGRADED', 'EXPERIMENTAL', 'DEPRECATED',
        'REQUIRES_RESTART', 'VALIDATION_FAILED',
      ]));
    });
    test('preserves the original 42 detailed capabilities inside the expanded master registry', () {
      final detailedIds = kingDpiAdvancedModels
          .where((model) => model.hasDetailedImplementationPlan)
          .map((model) => model.id)
          .toSet();
      final registryIds = kingTransportCapabilities.map((item) => item.id).toSet();
      expect(detailedIds, hasLength(42));
      expect(registryIds, containsAll(detailedIds));
    });
    test('includes all 23 newly supplied identifiers without duplicates', () {
      final ids = kingTransportCapabilities.map((e) => e.id).toSet();
      expect(ids, containsAll(["natural_language_steganography","flowpaint","deepevade","covert_timing_channel_ebpf_xdp","ts_morph","tcp_timestamp_exploitation","gutd_v3_tc_xdp","amneziawg_2_protocol_imitation","sip_rtp_syslog_tunneling","dns_phonotactics_stateless_tunneling","icmp_tunneling_bpf","bgp_ospf_hijacking_via_tunnels","tiredvpn","trusttunnel","censhaper","udpn","upgen","proteus","yume","qeli","covert_l2_l3_sip_signaling","stun_optional_attribute_channel","history_covert_relative_timing"]));
      expect(ids, hasLength(357));
    });
    test('covert-channel and route-hijack items are inventory-only, not active features', () {
      final byId = {for (final item in kingTransportCapabilities) item.id: item};
      for (final id in ['natural_language_steganography','covert_timing_channel_ebpf_xdp',
        'dns_phonotactics_stateless_tunneling','icmp_tunneling_bpf',
        'covert_l2_l3_sip_signaling',
        'stun_optional_attribute_channel','history_covert_relative_timing']) {
        expect(byId[id]!.state, anyOf(KingTransportState.notApplied,KingTransportState.unsupported));
      }
    });
    test('BGP/OSPF retains its identifier and reports gateway control separately from live adjacency', () {
      final item = kingTransportCapabilityById('bgp_ospf_hijacking_via_tunnels')!;
      expect(item.state, KingTransportState.supported);
      expect(item.layer, 'routing-control-plane');
      expect(item.evidence, contains('route-admission policy engine is implemented'));
      expect(item.evidence, contains('owner-managed FRRouting config/apply'));
      expect(item.evidence, contains('owner-authenticated mTLS gateway agent'));
      expect(item.evidence, contains('Live peer authentication/session establishment'));
    });
    test('packet-level features require a native adapter', () {
      final byId = {for (final item in kingTransportCapabilities) item.id: item};
      for (final id in ['tcp_desync','syn_data_injection','tcp_timestamp_faking',
        'tcp_sequence_overlap','tcp_oob_data','ip_udp_fragmentation','udp_length_padding']) {
        expect(byId[id]!.state, KingTransportState.unsupported);
      }
    });
  });

    test('Hydra registry reports native watchdog score-based backup selection', () {
      final item = kingTransportCapabilityById('hydra_gateway_rotation')!;
      expect(item.state, KingTransportState.applied);
      expect(item.evidence, contains('highest-scored eligible backup'));
      expect(item.evidence, contains('deterministic tie-breaker'));
      expect(item.evidence, contains('not proof of protocol-level DPI'));
    });
        test('registry lookup is stable and never guesses unknown IDs', () {
      expect(kingTransportCapabilityById(' TCP_DESYNC ')!.id, 'tcp_desync');
      expect(kingTransportCapabilityById('netrix_native_list')!.id, 'netrix');
      expect(kingTransportCapabilityById('RIPDPI_RESEARCH_LIST')!.id, 'ripdpi');
      expect(kingTransportCapabilityById('missing-capability'), isNull);
      expect(kingTransportCapabilityById('   '), isNull);
    });
    test('layer and state queries return immutable filtered snapshots', () {
      final nativeTcp = kingTransportCapabilitiesForLayer('NATIVE-TCP');
      expect(nativeTcp, isNotEmpty);
      expect(nativeTcp.every((item) => item.layer == 'native-tcp'), isTrue);
      final pending = kingTransportCapabilitiesInStates([KingTransportState.notApplied]);
      expect(pending, isNotEmpty);
      expect(pending.every((item) => item.state == KingTransportState.notApplied), isTrue);
      expect(kingTransportCapabilitiesForLayer('  '), isEmpty);
      expect(kingTransportCapabilitiesInStates(const []), isEmpty);
    });
  group('KING protocol availability radar', () {
    test('deduplicates explicit endpoints and labels its evidence narrowly', () async {
      final result = await KingProtocolAvailabilityRadar().scan([
        Uri(scheme:'tcp',host:'127.0.0.1',port:1),
        Uri(scheme:'tcp',host:'127.0.0.1',port:1),
        Uri(scheme:'file',path:'/etc/passwd'),
      ], timeout: const Duration(milliseconds:100));
      expect(result, hasLength(1));
      expect(result.single.toJson()['evidenceScope'], 'tcp_connect_only');
    });
    test('performs an HTTP HEAD check and labels response evidence separately', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        request.response.statusCode = HttpStatus.noContent;
        await request.response.close();
      });
      try {
        final result = await KingProtocolAvailabilityRadar().scan([
          Uri(scheme: 'http', host: '127.0.0.1', port: server.port, path: '/health'),
        ]);
        expect(result.single.state, 'HTTP_RESPONDED');
        expect(result.single.reachable, isTrue);
        expect(result.single.toJson()['evidenceScope'], 'http_response_with_platform_tls_validation');
      } finally {
        await server.close(force: true);
      }
    });
    test('cancellation closes an in-flight HTTP client', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final received = Completer<void>();
      server.listen((request) {
        if (!received.isCompleted) received.complete();
      });
      final cancellation = KingProbeCancellation();
      try {
        final scan = KingProtocolAvailabilityRadar().scan([
          Uri(scheme: 'http', host: '127.0.0.1', port: server.port, path: '/slow'),
        ], timeout: const Duration(seconds: 10), cancellation: cancellation);
        await received.future.timeout(const Duration(seconds: 2));
        cancellation.cancel();
        final result = await scan.timeout(const Duration(seconds: 2));
        expect(result.single.state, 'CANCELLED');
        expect(result.single.reachable, isFalse);
      } finally {
        await server.close(force: true);
      }
    });
    test('honors pre-cancelled scans', () async {
      final cancellation = KingProbeCancellation()..cancel();
      final result = await KingProtocolAvailabilityRadar().scan(
        [Uri(scheme:'tcp',host:'127.0.0.1',port:1)], cancellation:cancellation);
      expect(result.single.state, 'CANCELLED');
    });
    test('bounds endpoint count and concurrency inputs', () async {
      final result = await KingProtocolAvailabilityRadar().scan(
        List.generate(12,(i)=>Uri(scheme:'tcp',host:'127.0.0.1',port:1000+i)),
        concurrency:100,maxEndpoints:2,timeout:const Duration(milliseconds:50));
      expect(result,hasLength(2));
    });
  });

  group('KING transport scheduling primitives', () {
    test('jitter is seeded, deterministic and bounded', () {
      final a=KingBoundedSegmentDelay(minimum:const Duration(milliseconds:10),
        maximum:const Duration(milliseconds:20),seed:7);
      final b=KingBoundedSegmentDelay(minimum:const Duration(milliseconds:10),
        maximum:const Duration(milliseconds:20),seed:7);
      for(var i=0;i<20;i++) {
        final delay=a.nextDelay();
        expect(delay.compareTo(const Duration(milliseconds:10)) >= 0,isTrue);
        expect(delay.compareTo(const Duration(milliseconds:20)) <= 0,isTrue);
        expect(delay,b.nextDelay());
      }
    });
    test('constant-rate pacer reserves byte intervals', () {
      final pacer=KingConstantRatePacer(bytesPerSecond:1000);
      final now=DateTime.utc(2026,1,1);
      expect(pacer.reserve(500,now:now),Duration.zero);
      expect(pacer.reserve(500,now:now),const Duration(milliseconds:500));
      pacer.reset();
      expect(pacer.reserve(1,now:now),Duration.zero);
    });
    test('gateway policy applies hysteresis and cooldown', () {
      final policy=KingGatewayHealthPolicy(failureThreshold:2,switchMargin:3,
        cooldown:const Duration(seconds:30));
      final now=DateTime.utc(2026,1,1);
      policy.record('a',healthy:true,now:now);
      policy.record('a',healthy:true,now:now);
      policy.record('b',healthy:false,now:now);
      policy.record('b',healthy:false,now:now);
      expect(policy.isCoolingDown('b',now:now),isTrue);
      expect(policy.choose(current:'a',gateways:['a','b'],now:now),isNull);
      policy.record('c',healthy:true,now:now);
      policy.record('c',healthy:true,now:now);
      policy.record('c',healthy:true,now:now);
      policy.record('c',healthy:true,now:now);
      policy.record('c',healthy:true,now:now);
      expect(policy.choose(current:'a',gateways:['a','b','c'],now:now),'c');
    });
  });
}
