"""Regression guard for the documented lock order in KingVpnService.

Documented order: lock -> coreLock -> tunLock (waitLock is taken under lock only).
The analyser must find exactly the expected edges on the real service, and must
flag an injected inversion. Any new locking edge fails this test until reviewed.
"""
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "android_src" / "KingVpnService.java"
ANALYSER = ROOT / "tools" / "lock_order_check.py"

EXPECTED_EDGES = {
    ("lock", "coreLock"),
    ("lock", "tunLock"),
    ("lock", "waitLock"),
    ("coreLock", "tunLock"),
}


def _load_analyser():
    spec = importlib.util.spec_from_file_location("lock_order_check", ANALYSER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LockOrderContractTest(unittest.TestCase):
    def setUp(self):
        self.mod = _load_analyser()

    def test_real_service_has_exactly_the_reviewed_lock_edges(self):
        edges, bodies = self.mod.analyse(SERVICE)
        self.assertGreater(len(bodies), 40)
        self.assertEqual(edges, EXPECTED_EDGES)

    def test_real_service_has_no_order_violations(self):
        edges, _ = self.mod.analyse(SERVICE)
        self.assertEqual(self.mod.violations(edges), [])

    def test_injected_inversion_is_detected(self):
        src = SERVICE.read_text(encoding="utf-8")
        # Inject an inverted acquisition: tunLock held while taking coreLock.
        marker = "    private boolean closeTun() {"
        self.assertIn(marker, src)
        injected = src.replace(marker, marker.replace(
            "private boolean closeTun() {",
            "private void injectedInversion() { synchronized (tunLock) { coreLock.lock(); coreLock.unlock(); } }\n" + marker))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "KingVpnService.java"
            p.write_text(injected, encoding="utf-8")
            edges, _ = self.mod.analyse(p)
        self.assertIn(("tunLock", "coreLock"), edges)
        self.assertIn(("tunLock", "coreLock"), self.mod.violations(edges))

    def test_reentrant_self_acquisition_is_not_a_violation(self):
        src = SERVICE.read_text(encoding="utf-8")
        marker = "    private boolean closeTun() {"
        injected = src.replace(marker,
            "    private void reentrantProbe() { synchronized (tunLock) { synchronized (tunLock) { } } }\n" + marker)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "KingVpnService.java"
            p.write_text(injected, encoding="utf-8")
            edges, _ = self.mod.analyse(p)
        self.assertEqual(self.mod.violations(edges), [])


if __name__ == "__main__":
    unittest.main()
