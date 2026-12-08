import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = (ROOT / "lib" / "config_forgery_engine.dart").read_text(encoding="utf-8")


class ConfigForgeryEngineStructureTest(unittest.TestCase):
    def test_engine_and_support_classes_are_declared_once(self):
        for name in (
            "KingConfigProfileTransformationEngine",
            "KingConfigRuntimeTransaction",
            "KingConfigTransformationProfile",
        ):
            self.assertEqual(
                len(re.findall(r"^class\\s+" + re.escape(name) + r"\\b", ENGINE, re.M)),
                1,
                msg=f"{name} must have one declaration",
            )

    def test_full_config_validators_are_single_and_connected(self):
        for name in (
            "_validFullSockopt",
            "_validFullOutbound",
            "_validFullTransportSettings",
        ):
            self.assertEqual(
                len(re.findall(r"static bool\\s+" + re.escape(name) + r"\\s*\\(", ENGINE)),
                1,
                msg=f"{name} must have one implementation",
            )
        start = ENGINE.index("static bool _validFullOutbound")
        end = ENGINE.index("static bool _validFullTransportSettings", start)
        outbound = ENGINE[start:end]
        self.assertIn("_validFullSockopt(stream['sockopt'])", outbound)

    def test_httpupgrade_family_uses_dedicated_host_field(self):
        start = ENGINE.index("case 'httpupgradeSettings':")
        end = ENGINE.index("default:", start)
        transport = ENGINE[start:end]
        self.assertIn("key.toLowerCase() == 'host'", transport)

    def test_no_truncated_replacement_fragments_remain(self):
        self.assertNotIn("static bool _validFullstatic bool", ENGINE)
        self.assertNotIn("RegExp(r'^[A-Za-z0-9_-]{1,64}\n", ENGINE)


if __name__ == "__main__":
    unittest.main()
