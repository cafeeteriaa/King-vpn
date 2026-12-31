"""Session 31 contract: the shadow-run hook in KingVpnService observes and never decides, and the registered
adapter identities match the core catalog. Source-level checks: the Android build is not run here."""
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ANDROID = os.path.join(ROOT, "android_src")


def read(name):
    with open(os.path.join(ANDROID, name), encoding="utf-8") as fh:
        return fh.read()


class ShadowRunHookContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.service = read("KingVpnService.java")
        start = cls.service.index("private final KingShadowRunOwner shadowRunOwner")
        end = cls.service.index("private static void shadowFailoverCompare(")
        cls.hook = cls.service[start:end]

    def test_hook_methods_exist_and_are_called_from_the_attempt_path(self):
        self.assertIn("beginShadowRun(s);", self.service)
        self.assertIn("recordShadowStartup(startupTraffic);", self.service)
        self.assertIn("recordShadowStartFailure();", self.service)
        self.assertIn("shadowRunOwner.begin(", self.service)
        self.assertIn("shadowRunOwner.complete(", self.service)
        self.assertIn("shadowRunOwner.cancelAll()", self.service)
        self.assertIn("cancelShadowRuns(\"service stop\");", self.service)

    def test_every_hook_method_is_wrapped_and_cannot_throw(self):
        for name in ("beginShadowRun", "recordShadowStartup", "recordShadowStartFailure", "cancelShadowRuns"):
            body = self.hook[self.hook.index("private void " + name + "("):]
            body = body[:body.index("\n    }\n") + 6]
            self.assertIn("try {", body, name)
            self.assertIn("catch (RuntimeException", body, name)

    def test_hook_never_touches_decisions_or_lifecycle(self):
        forbidden = ["ok =", "activeCore", "tun =", "stopCoreNow", "closeTun", "return false",
                     "lastError", "coreRegistry", "activeCore", "startFlow", "bringUp(", "establish("]
        for token in forbidden:
            self.assertNotIn(token, self.hook, "hook must not use: " + token)

    def test_startup_gate_is_unchanged(self):
        self.assertIn("startupTraffic = verifyStartupTraffic();", self.service)
        self.assertIn("recordShadowStartup(startupTraffic);", self.service)
        self.assertIn("if (!startupTraffic) {", self.service)

    def test_failed_core_start_closes_the_active_shadow_run(self):
        self.assertIn("if (!ok) {", self.service)
        self.assertIn("recordShadowStartFailure();", self.service)
        self.assertIn('"core-start-failed"', self.service)

    def test_service_relative_deadlines_use_monotonic_clock(self):
        self.assertNotIn("System.currentTimeMillis()", self.service)
        self.assertIn("android.os.SystemClock.elapsedRealtime()", self.service)
        self.assertIn("BRING_UP_TIMEOUT_MS", self.service)
        self.assertIn("tunRetry.onAttempt(now, locked, released)", self.service)

    def test_shadow_run_tracking_has_an_off_switch(self):
        self.assertIn("private static final boolean SHADOW_RUN_TRACKING = true;", self.service)


class CoreRegistryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ids = read("KingCoreIds.java")
        cls.catalog = read("KingCoreCatalog.java")
        cls.service = read("KingVpnService.java")

    def _constants(self):
        return dict(re.findall(r'public static final String (\w+) = "([^"]+)";', self.ids))

    def _catalog_ids(self):
        consts = self._constants()
        ids = set()
        for ref in re.findall(r"new Entry\((\w+(?:\.\w+)?),", self.catalog):
            name = ref.split(".")[-1]
            ids.add(consts[name])
        return ids

    def _registered_ids(self):
        ids = set(re.findall(r'new KingSingBoxCoreAdapter\("([^"]+)"', self.service))
        for cls_name, field in (("KingXrayCoreAdapter", "xrayCore"),
                                ("KingAmneziaWgCoreAdapter", "amneziaWgCore"),
                                ("KingLeafCoreAdapter", "leafCore")):
            src = read(cls_name + ".java")
            m = re.search(r'public String id\(\) \{ return "([^"]+)"; \}', src) or \
                re.search(r'public String id\(\)\s*\{\s*return "([^"]+)";', src)
            self.assertIsNotNone(m, cls_name + " must expose a literal id()")
            ids.add(m.group(1))
        return ids

    def test_registered_identities_match_the_catalog(self):
        self.assertEqual(self._registered_ids(), self._catalog_ids())

    def test_every_registration_call_is_present_and_the_alias_is_kept(self):
        calls = re.findall(r"coreRegistry\.register\((\w+)\);", self.service)
        self.assertEqual(len(calls), 8, "all eight registrations must remain")
        self.assertIn("singBoxHyphenAliasCore", calls, "the sing-box alias registration must not be removed")

    def test_catalog_defines_seven_canonical_identities(self):
        consts = self._constants()
        canonical = {consts[n] for n in ("XRAY", "SING_BOX", "AMNEZIAWG", "NTHLINK",
                                         "HYSTERIA2", "SHADOWSOCKS", "WIREGUARD")}
        self.assertEqual(len(canonical), 7)
        self.assertTrue(canonical <= self._catalog_ids())


if __name__ == "__main__":
    unittest.main()
