"""Source guard: no native state query may run while tunLock is held.

Adapter queries (isRunning, lifecycleState) can wait on native calls up to their
deadline. KingVpnService must never make them inside `synchronized (tunLock)`.
The guard brace-matches each tunLock block. A negative control proves the guard
detects a violation, and the Session 008 tree is checked to show the original bug
is caught.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "android_src" / "KingVpnService.java"
FORBIDDEN = ("isRunning(", "lifecycleState(", ".stop(", "stopCore(")
BLOCK_START = re.compile(r"synchronized\s*\(\s*tunLock\s*\)\s*\{")


def strip_comments(src):
    src = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group(0)), src, flags=re.S)
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)


def tunlock_blocks(src):
    """Yield the text inside every `synchronized (tunLock) { ... }` block."""
    clean = strip_comments(src)
    for m in BLOCK_START.finditer(clean):
        depth, i = 1, m.end()
        while i < len(clean) and depth:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        yield clean[m.end():i - 1]


def violations(src):
    found = []
    for block in tunlock_blocks(src):
        for token in FORBIDDEN:
            if token in block:
                found.append(token)
    return found


class TunLockDisciplineTest(unittest.TestCase):
    def test_negative_control_detects_native_query_under_lock(self):
        bad = "class X { void f() { synchronized (tunLock) { boolean r = core.isRunning(); } } }"
        self.assertIn("isRunning(", violations(bad))

    def test_negative_control_ignores_comments_and_clean_blocks(self):
        ok = ("class X { void f() { /* core.isRunning() in a comment */\n"
              "  boolean r = core.isRunning();\n"
              "  synchronized (tunLock) { closeQuietly(tun); coreStopping = true; } } }")
        self.assertEqual(violations(ok), [])

    def test_service_has_no_native_query_under_tunlock(self):
        src = SERVICE.read_text(encoding="utf-8")
        self.assertGreaterEqual(len(list(tunlock_blocks(src))), 4)
        self.assertEqual(violations(src), [],
                         "KingVpnService makes a native call while holding tunLock")

    def test_session_008_tree_violates_the_guard(self):
        """Proves the guard catches the original bug (run only when the S008 tree exists)."""
        original = ROOT.parent / "s008" / "android_src" / "KingVpnService.java"
        if not original.exists():
            self.skipTest("Session 008 reference tree not present")
        found = violations(original.read_text(encoding="utf-8"))
        self.assertTrue(found, "guard failed to detect the Session 008 native query under tunLock")


if __name__ == "__main__":
    unittest.main()
