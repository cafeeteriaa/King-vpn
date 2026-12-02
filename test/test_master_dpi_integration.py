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
 def test_country_catalogue_contains_all_iso_alpha2_entries(self):
  import re
  s=(ROOT/'lib/main.dart').read_text(encoding='utf-8')
  b=s.split('const countryFa = {',1)[1].split('// Longer / more specific phrases',1)[0]
  codes=set(re.findall(r"'([A-Z]{2})'\\s*:",b))
  self.assertGreaterEqual(len(codes),249);self.assertIn('KP',codes);self.assertIn('AX',codes)
 def test_no_new_vpn_core_dependency_added(self):
  s=(ROOT/'build_app/pubspec.yaml').read_text(encoding='utf-8')
  self.assertIn('flutter_v2ray_client: 3.5.0',s)
  self.assertNotIn('sing_box:',s);self.assertNotIn('hysteria:',s);self.assertNotIn('wireguard:',s)
if __name__=='__main__':unittest.main()
