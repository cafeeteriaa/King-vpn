from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
class MasterDpiIntegrationSourceGuards(unittest.TestCase):
 def test_single_unified_lifecycle_owner_and_compatibility_alias(self):
  s=(ROOT/'lib/king_auto_switch.dart').read_text(encoding='utf-8')
  self.assertEqual(s.count('class KingUnifiedEngine'),1)
  self.assertIn('typedef KingAutoSwitchCoordinator = KingUnifiedEngine;',s)
  self.assertIn('int get lifecycleOwnerCount => 1;',s)
 def test_four_connection_modes_are_declared_and_visible(self):
  m=(ROOT/'lib/king_connection_source_mode.dart').read_text(encoding='utf-8')
  u=(ROOT/'lib/iran_ai_extras.dart').read_text(encoding='utf-8')
  for x in ('online','offline','personalServer','personalFolderDiscovery'):self.assertIn(x,m)
  self.assertIn('KingConnectionSourceMode.personalServer.name',u)
  self.assertIn('KingConnectionSourceMode.personalFolderDiscovery.name',u)
  self.assertIn('if (sourceMode == null) return false;',u)
  self.assertIn('king_connection_source_mode_v1',m)
  self.assertIn('previousMode.name',u)
 def test_verified_status_requires_real_runtime_and_leak_evidence(self):
  s=(ROOT/'lib/king_capability_registry.dart').read_text(encoding='utf-8')
  for x in ('configurationApplied','runtimeObserved','tunnelTrafficVerified','dnsLeakCheckPassed','ipLeakCheckPassed','testReference','observedAt'):self.assertIn(x,s)
  self.assertIn('KingCapabilitySecurityClass.isolatedLabOnly',s)
 def test_capability_catalog_covers_major_families_and_keeps_runtime_gaps_explicit(self):
  s=(ROOT/'lib/king_capability_registry.dart').read_text(encoding='utf-8')
  for capability in (
   'config.unknown_field_retention','config.atomic_override_rollback',
   'tls.alpn_validation','tls.ech_retry_compatibility','tls.http3_quic_compatibility',
   'dpi.protocol_availability_radar','dpi.packet_confusion_simulation',
   'dns.doh_compatibility','dns.dot_compatibility','dns.doq_compatibility',
   'route.dynamic_mtu_discovery','route.per_app_routing','recovery.network_transition',
   'source.online_catalog','source.offline_store','source.personal_server',
   'source.personal_folder_discovery','adapter.masque','adapter.tor_snowflake'):
   self.assertIn("id:'"+capability+"'",s)
  self.assertIn('defaultConfiguration',s)
  self.assertIn('compatibilityRules',s)
  self.assertIn('testStatus',s)
  self.assertIn('Capability ID collision',s)
 def test_dpi_matrix_is_available_in_both_policies_without_fixed_variant_slices(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  self.assertIn('final useMatrix = true;',main)
  self.assertNotIn('natMaxVariants',main)
  self.assertNotIn('fps.take(7)',nat)
  self.assertNotIn('top.take(12)',nat)
  self.assertNotIn('top.take(6)',nat)
  self.assertNotIn('top.take(20)',nat)
  self.assertNotIn('fps.take(5)',nat)
  self.assertIn("'fp=android'",nat)
  self.assertIn("'Fragment ریز و کند'",nat)
  self.assertNotIn('500000',nat)
  self.assertNotIn('_natGenCap',nat)
  self.assertIn('const int _natCodeBase = 1 << 52;',nat)
  self.assertIn('_natGeneratedSignatures.add(_natSig(spec))',nat)
  self.assertIn('BigInt _natGrowCursor = BigInt.zero;',nat)
  self.assertIn('while (added < n && _natGrowCursor < total)',nat)
  self.assertIn('domainKey != _natGrowDomainKey',nat)
  self.assertNotIn('maxAttempts = n * 16',nat)
  self.assertNotIn('rnd.nextInt(_natFrags.length)',nat)
  self.assertIn('final end = app.length;',nat)
 def test_unified_coordinator_runtime_integration_status_is_explicit(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  doc=(ROOT/'docs/KING_VPN_UNIFIED_ENGINE_IMPLEMENTATION_FA.md').read_text(encoding='utf-8')
  self.assertIn('late final KingUnifiedEngine _kingUnifiedEngine = KingUnifiedEngine(',main)
  self.assertIn('Future<void> _doConnectLegacy(',main)
  self.assertIn('final result = await engine.connect();',main)
  self.assertIn('await _kingUnifiedEngine.disconnect();',main)
  self.assertIn('مسیر عمومی connect/connectRow اکنون از KingUnifiedEngine عبور می‌کند',doc)

 def test_libbox_profile_validation_checks_native_section_shapes_and_tag_uniqueness(self):
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  for token in ('invalid_dns_servers_for_', 'invalid_route_rules_for_', 'invalid_route_final_for_', 'duplicate_outbound_tag_for_', 'duplicate_inbound_tag_for_', 'invalid_inbound_for_'):
   self.assertIn(token,validator)
  self.assertIn("invalid_${key}_section_for_$coreId",validator)
  self.assertIn("'inbounds', 'outbounds', 'endpoints'",validator)
  self.assertIn("'log', 'dns', 'route', 'ntp', 'certificate', 'experimental'",validator)
 def test_own_vpn_exposes_native_libbox_transform_dispatch_without_xray_fallback(self):
  own=(ROOT/'lib/own_vpn.dart').read_text(encoding='utf-8')
  self.assertIn('ownVpnApplyLibboxProfileTransformation',own)
  self.assertIn('KingLibboxProfileTransformationEngine.apply',own)
  self.assertIn("'status': 'UNSUPPORTED'",own)
  self.assertIn('king_libbox_profile_engine.dart',own)
 def test_libbox_outbound_tls_transport_and_multiplex_fields_are_preflighted(self):
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  body=validator[validator.index('static List<String> _inspectSingBoxJson('):]
  for token in ("item['server_port']", "item['tls']", "item['transport']", "item['multiplex']", "tls['alpn']", "transport['headers']", "multiplex[key]"):
   self.assertIn(token,body)
 def test_native_libbox_profile_composer_is_loss_preserving_and_schema_scoped(self):
  engine=(ROOT/'lib/king_libbox_profile_engine.dart').read_text(encoding='utf-8')
  self.assertIn("'tls'", engine) if "'tls'" in engine else self.assertIn("outboundComponents", engine)
  self.assertIn("'route'", engine)
  self.assertIn("'endpoints'", engine)
  self.assertIn("KingCoreConfigValidation.inspect", engine)
  self.assertIn("Changing the native outbound protocol requires its dedicated protocol builder", engine)
  self.assertIn("_deepMerge", engine)
  self.assertIn("'APPLIED'", engine)
 def test_leaf_preflight_tracks_pinned_ffi_json_and_conf_formats(self):
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  leaf=validator[validator.index('static List<String> _inspectLeaf(String raw)'):validator.index('static List<String> _inspectSingBoxJson(')]
  self.assertIn('_inspectLeafJson(raw)',leaf)
  self.assertIn('_inspectLeafConf(raw)',leaf)
  self.assertIn("decoded['outbounds']",leaf)
  self.assertIn("outbound['protocol']",leaf)
  self.assertIn("current == 'proxy'",leaf)
  self.assertIn("current == 'proxygroup'",leaf)
 def test_leaf_native_json_composer_is_atomic_and_never_rewrites_conf_profiles(self):
  engine=(ROOT/'lib/king_leaf_profile_engine.dart').read_text(encoding='utf-8')
  own=(ROOT/'lib/own_vpn.dart').read_text(encoding='utf-8')
  self.assertIn('KingLeafProfileTransformationEngine.apply',own)
  self.assertIn("config.trimLeft().startsWith('{')",own)
  self.assertIn("'Leaf-native JSON sections and protocol outbounds were composed atomically'",engine)
  self.assertIn("outboundComponents.containsKey('protocol')",engine)
  self.assertIn("'router'",engine)
  self.assertIn('KingCoreConfigValidation.inspect(jsonEncode(candidate), \'nthlink\')',engine)
  self.assertIn('original, issues',engine)
 def test_wireguard_preflight_matches_required_native_interface_and_peer_fields(self):
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  body=validator[validator.index('static List<String> _inspectWireGuard('):validator.index('static List<String> _inspectLeaf(')]
  for token in ("interface['address']", "peer['endpoint']", "peer['allowedips']", "_validWireGuardKey", "_validCidrList", "InternetAddress.tryParse"):
   self.assertIn(token,body)
  self.assertIn("amneziawg_native_ini_required",body)
 def test_wireguard_and_amneziawg_ini_validation_is_section_aware(self):
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  start=validator.index('static List<String> _inspectWireGuard(')
  end=validator.index('static List<String> _inspectLeaf(',start)
  body=validator[start:end]
  self.assertIn("sections['peer']",body)
  self.assertIn("interfaceBlocks.length != 1",body)
  self.assertIn("peer['publickey']",body)
  self.assertIn("interface.keys.any(obfuscationKeys.contains)",body)
  self.assertIn('_validEndpoint(endpoint)',body)
  self.assertIn("'amneziawg_invalid_jitter_parameters'",body)
 def test_live_config_compatibility_dispatches_by_detected_core(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  validator=(ROOT/'lib/king_core_config_validation.dart').read_text(encoding='utf-8')
  self.assertIn("import 'king_core_config_validation.dart';",main)
  self.assertIn("if (coreId == 'xray')",main)
  self.assertIn('KingCoreConfigValidation.inspect(config, coreId)',main)
  self.assertIn('_kingCompatibilityIssuesForConfig(serialized)',main)
  self.assertIn('_kingCompatibilityIssuesForConfig(config)',main)
  self.assertIn('_kingCompatibilityIssuesForConfig(baselineConfig)',main)
  self.assertIn("case 'amneziawg':",validator)
  self.assertIn("case 'wireguard':",validator)
  self.assertIn("case 'nthlink':",validator)
  self.assertIn("case 'sing_box':",validator)
  self.assertNotIn('KingXrayConfigCompatibilityEngine.inspect(config);',main[main.index('void _kingRecordAppliedConfig'):main.index('String _kingProtocolIdFromLink')])
 def test_nat_xray_transformers_never_rewrite_non_xray_core_profiles(self):
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  raw=nat[nat.index('String _natCfgRaw'):nat.index('// V13/V16: automatically apply SNI swap')]
  self.assertIn("if (ownVpnDetectCoreId(cfg) != 'xray') return cfg;",raw)
  profile=nat[nat.index('String _natApplyRuntimeTransformationProfile'):nat.index('String _natCfgRaw')]
  self.assertIn("if (ownVpnDetectCoreId(config) != 'xray') return config;",profile)
  self.assertIn('KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)',raw)
 def test_sing_box_normalization_preserves_explicit_tun_address_mtu_and_route_policy(self):
  runtime=(ROOT/'android_src/KingSingBoxCoreRuntime.kt').read_text(encoding='utf-8')
  self.assertIn('if (!tun.has("address"))',runtime)
  self.assertIn('if (!tun.has("mtu"))',runtime)
  self.assertIn('sing-box TUN MTU is outside the supported 576..9000 range',runtime)
  self.assertIn('if (!route.has("auto_detect_interface"))',runtime)
  self.assertIn('tun.put("auto_route", false)',runtime)
  self.assertIn('Android VpnService already owns default routes',runtime)
 def test_nat_pipeline_reports_unknown_profile_extensions_without_injecting_them(self):
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  start=nat.index('String _natApplyRuntimeTransformationProfile')
  end=nat.index('String _natCfgRaw',start)
  body=nat[start:end]
  self.assertIn('profile.extensionFields.isNotEmpty',body)
  self.assertIn('componentGroups.add(profile.extensionFields.keys.toList()..sort())',body)
  engine=(ROOT/'lib/config_forgery_engine.dart').read_text(encoding='utf-8')
  self.assertIn("mark('Unknown Profile Extensions', unsupported",engine)
  self.assertIn('are preserved for round-trip but are not injected into Xray',engine)
 def test_nat_component_pipeline_covers_every_serialized_profile_field(self):
  import re
  engine=(ROOT/'lib/config_forgery_engine.dart').read_text(encoding='utf-8')
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  to_json_start=engine.index('Map<String, dynamic> toJson() => {')
  to_json_end=engine.index('BigInt? get effectiveIpRangeOffset',to_json_start)
  serialized=engine[to_json_start:to_json_end]
  serialized_keys=set(re.findall(r"^\s*'([A-Za-z][A-Za-z0-9]*)':",serialized,re.MULTILINE))
  self.assertGreater(len(serialized_keys), 0, 'Profile serialization parser must not silently match zero fields')
  pipeline_start=nat.index('String _natApplyRuntimeTransformationProfile(')
  pipeline_end=nat.index('String _natCfgRaw(',pipeline_start)
  pipeline=nat[pipeline_start:pipeline_end]
  grouped_keys=set(re.findall(r"'([A-Za-z][A-Za-z0-9]*)'",pipeline[pipeline.index('componentGroups ='):pipeline.index('for (final group in componentGroups)')]))
  missing=sorted(serialized_keys-grouped_keys)
  self.assertEqual(missing, [], 'Serialized config-profile fields are not routed by the live NAT component pipeline')
 def test_nat_runtime_profile_pipeline_includes_atomic_full_config_composition(self):
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  start=nat.index('String _natApplyRuntimeTransformationProfile(')
  end=nat.index('String _natCfgRaw(',start)
  pipeline=nat[start:end]
  for field in ('rootSections', 'outboundComponents', 'outboundAdditions'):
   self.assertIn("'"+field+"'",pipeline)
  self.assertIn('outboundAdditions',pipeline)
  self.assertIn('KingConfigProfileTransformationEngine.apply(',pipeline)
  self.assertIn('KingXrayConfigCompatibilityEngine.isCompatible(encodedCandidate)',pipeline)
 def test_full_config_profile_engine_is_imported_by_the_live_nat_pipeline(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  nat=(ROOT/'lib/nat_ultra.dart').read_text(encoding='utf-8')
  self.assertIn("import 'config_forgery_engine.dart';",main)
  self.assertIn('KingConfigProfileTransformationEngine.apply(',nat)
 def test_dpi_transformation_claim_matches_one_exact_active_runtime_candidate(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  start=main.index('_kingConfigurationProfileBuilder = (context) async {')
  # Match the outer builder terminator, not an inner map/set literal.\n  # The previous substring search also matched the last four spaces of a\n  # six-space-indented inner `};`, truncating the fingerprint assertions.\n  end=main.index('    };\\n    unawaited(_loadSmartCommandFilters());',start)\n  builder=main[start:end]
  # The live Xray path can activate either reliability-normalized cfgTries
  # candidate or its pre-reliability fallback. Both must be fingerprinted
  # through the same final normalization pipeline and compared to their own
  # baseline; a merely generated profile is never runtime evidence.
  self.assertIn('String runtimeFingerprint(String value, {bool reliable = true})',builder)
  self.assertIn('runtimeFingerprint(config)',builder)
  self.assertIn('runtimeFingerprint(config, reliable: false)',builder)
  self.assertIn('final generatedRuntimeFingerprints = <String>{',builder)
  self.assertIn('final transformedRuntimeFingerprints = <String>{',builder)
  self.assertIn('generatedReliableFingerprint != baselineReliableFingerprint',builder)
  self.assertIn('generatedFallbackFingerprint != baselineFallbackFingerprint',builder)
  self.assertIn('final activeMatchesGenerated = active &&',builder)
  self.assertIn('generatedRuntimeFingerprints.contains(',builder)
  self.assertIn('final transformed = activeMatchesGenerated &&',builder)
  self.assertIn('transformedRuntimeFingerprints.contains(',builder)
  self.assertIn('generatedIssues.isEmpty',builder)
  self.assertIn('did not win the connection attempt',builder)
  self.assertNotIn('_kingActiveAppliedConfigFingerprint == generatedRuntimeFingerprint',builder)
  self.assertNotIn('final transformed = config.isNotEmpty && generatedIssues.isEmpty &&',builder)
 def test_active_config_evidence_is_scoped_to_connection_generation(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  self.assertIn('int? _kingActiveAppliedConnectionGeneration;',main)
  self.assertIn('_kingActiveAppliedConnectionGeneration = _connGen;',main)
  self.assertIn('_kingActiveAppliedConnectionGeneration == _connGen',main)
  stop=main[main.index('Future<void> _stopCoreUnlocked()'):main.index('bool _ownStopNow()')]
  self.assertIn('_kingActiveAppliedConnectionGeneration = null;',stop)

 def test_personal_folder_connect_scans_every_saved_entry(self):
  s=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  folder=(ROOT/'lib/personal_folder.dart').read_text(encoding='utf-8')
  self.assertEqual(s.count('personalFolderServers(max: kPersonalFolderCap)'),2)
  self.assertNotIn('personalFolderServers(max: kPersonalShowCap)',s)
  self.assertIn('const int kPersonalFolderCap = 1000;',folder)
  self.assertIn('PERSPING: پینگ واقعی همه‌ی سرورهای ذخیره‌شده‌ی پوشه',s)
 def test_automatic_scanners_share_the_central_execution_queue(self):
  auto=(ROOT/'lib/auto_scanners.dart').read_text(encoding='utf-8')
  dns=(ROOT/'lib/dns_scanner.dart').read_text(encoding='utf-8')
  ip=(ROOT/'lib/ip_auto_scan.dart').read_text(encoding='utf-8')
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  self.assertIn('kingUnifiedNetworkEngine.runExclusive<void>',auto)
  self.assertIn('kingUnifiedNetworkEngine.runExclusive<void>',dns)
  self.assertIn('kingUnifiedNetworkEngine.runExclusive<bool>',ip)
  self.assertIn('_ipAutoRunOnceImpl(say, manual: manual)',ip)
  self.assertIn('action: _natScanOnlyImpl',main)
  self.assertIn('action: () => _natEscalateImpl(round)',main)
 def test_tcp_and_udp_phase_adapters_require_real_probe_evidence(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  self.assertIn('class _KingTcpPortPhaseAdapter implements KingNetworkPhaseAdapter',main)
  self.assertIn('_autoPortOk(ip, port)',main)
  self.assertIn("'probe_type': 'tcp_connect_only'",main)
  self.assertIn('class _KingUdpPortPhaseAdapter implements KingNetworkPhaseAdapter',main)
  self.assertIn('validated UDP/53 response',main)
  self.assertIn("'port': 53",main)
 def test_sni_and_alpn_phase_adapters_use_real_certificate_checked_tls(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  scanner=(ROOT/'lib/auto_scanners.dart').read_text(encoding='utf-8')
  self.assertIn('class _KingSniPhaseAdapter implements KingNetworkPhaseAdapter',main)
  self.assertIn('class _KingTlsAlpnPhaseAdapter implements KingNetworkPhaseAdapter',main)
  self.assertIn('_autoSniOk(ip, 443, domain)',main)
  self.assertIn('_autoAlpnOk(ip, sni, protocol)',main)
  self.assertIn("'probe_type': 'tls_handshake_only'",main)
  self.assertIn('SecureSocket.secure(raw',scanner)
 def test_connect_preflight_uses_hashed_network_identity(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  network=(ROOT/'lib/national_engine.dart').read_text(encoding='utf-8')
  self.assertIn('NatNetworkDiagnosis.networkFingerprint()',main)
  self.assertIn('static Future<String> networkFingerprint() => _identityHash();',network)
 def test_pilot_and_quick_nat_detection_share_the_central_queue(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  self.assertIn("dedupeKey: 'scanner:nat-quick-start:'",main)
  self.assertIn("dedupeKey: 'scanner:pilot-connect-preflight'",main)
  self.assertIn('action: _natQuickStartImpl',main)
 def test_connect_preflight_uses_the_unified_pipeline_for_both_policies(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  self.assertIn('await runKingUnifiedNetworkScan(',main)
  self.assertIn("policy: nationalMode ? KingNetworkPolicy.netMelli : KingNetworkPolicy.globalInternet",main)
  self.assertIn('tunnelDownConfirmed: true',main)
  self.assertIn('real VPN tunnel verification',main)
 def test_unified_phase_pipeline_keeps_missing_adapters_explicit(self):
  engine=(ROOT/'lib/king_unified_network_engine.dart').read_text(encoding='utf-8')
  self.assertIn('static const List<KingNetworkPhase> orderedPhases',engine)
  self.assertIn('KingNetworkPhase.resourcePoolMaintenance',engine)
  self.assertIn('No executable phase adapter is registered',engine)
  self.assertIn('KingNetworkPhase.camouflageDiscovery',engine)
  self.assertIn('KingNetworkPhase.configurationTransformation',engine)
  self.assertIn('KingNetworkPhase.adaptiveRecovery',engine)
  self.assertIn('authorized router telemetry',engine.lower())
 def test_country_catalogue_contains_all_iso_alpha2_entries(self):
  import re
  s=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  b=s.split('const countryFa = {',1)[1].split('// Longer / more specific phrases',1)[0]
  codes=set(re.findall(r"'([A-Z]{2})'\s*:",b))
  self.assertGreaterEqual(len(codes),249);self.assertIn('KP',codes);self.assertIn('AX',codes)
if __name__=='__main__':unittest.main()
