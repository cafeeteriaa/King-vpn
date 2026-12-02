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
 def test_unified_coordinator_runtime_integration_status_is_explicit(self):
  main=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  doc=(ROOT/'docs/KING_VPN_UNIFIED_ENGINE_IMPLEMENTATION_FA.md').read_text(encoding='utf-8')
  self.assertIn('late final KingUnifiedEngine _kingUnifiedEngine = KingUnifiedEngine(',main)
  self.assertIn('Future<void> _doConnectLegacy(',main)
  self.assertIn('final result = await engine.connect();',main)
  self.assertIn('await _kingUnifiedEngine.disconnect();',main)
  self.assertIn('مسیر عمومی connect/connectRow اکنون از KingUnifiedEngine عبور می‌کند',doc)
 def test_personal_folder_connect_scans_every_saved_entry(self):
  s=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  folder=(ROOT/'lib/personal_folder.dart').read_text(encoding='utf-8')
  self.assertEqual(s.count('personalFolderServers(max: kPersonalFolderCap)'),2)
  self.assertNotIn('personalFolderServers(max: kPersonalShowCap)',s)
  self.assertIn('const int kPersonalFolderCap = 1000;',folder)
  self.assertIn('PERSPING: پینگ واقعی همه‌ی سرورهای ذخیره‌شده‌ی پوشه',s)
 def test_country_catalogue_contains_all_iso_alpha2_entries(self):
  import re
  s=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  b=s.split('const countryFa = {',1)[1].split('// Longer / more specific phrases',1)[0]
  codes=set(re.findall(r"'([A-Z]{2})'\s*:",b))
  self.assertGreaterEqual(len(codes),249);self.assertIn('KP',codes);self.assertIn('AX',codes)
if __name__=='__main__':unittest.main()
