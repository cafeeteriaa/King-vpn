"""Static guards for the TUN release retry wiring and the stopEverything/activeCore ordering.

Dynamic service behaviour cannot be run here (no Android SDK). These guards pin the
structural properties the review depends on, with negative controls.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "android_src" / "KingVpnService.java"


def method_body(src, signature):
    """Return the text of the method whose header contains `signature` (brace-matched)."""
    i = src.index(signature)
    open_brace = src.index("{", i)
    depth, j = 0, open_brace
    while j < len(src):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace:j + 1]
        j += 1
    raise AssertionError("unbalanced braces for " + signature)


def check_wiring(src):
    problems = []
    required = ["private void runTunRetry(long cycle, long scheduleId)", "private boolean bringUp(Srv s, int myAttempt)",
                "public void onDestroy()"]
    missing = [sig for sig in required if sig not in src]
    if missing:
        return ["missing method: " + m for m in missing]
    if src.count("requestTunRelease(") < 9:
        problems.append("fewer than 9 retention sites request a TUN release")
    if len(re.findall(r"if \(stopped\) closeTun\(\);\s*else requestTunRelease", src)) != 3:
        problems.append("the three stopped/closeTun sites must request a release when not stopped")
    run = method_body(src, "private void runTunRetry(long cycle, long scheduleId)")
    if "stopWatchdog" in run or "scheduleTask(" in run:
        problems.append("retry owner must not touch the watchdog schedule")
    if "scheduleId != tunRetryScheduleSeq" not in run:
        problems.append("retry must reject a stale scheduled task")
    if "coreLock.tryLock" not in run:
        problems.append("retry must take coreLock (no overlap with a start)")
    if re.search(r"\bbringUp\(|\bstartCore\(|\.start\(", run):
        problems.append("retry must never start a core")
    bring = method_body(src, "private boolean bringUp(Srv s, int myAttempt)")
    if bring.index("refreshListener()") > bring.index("activeCore = core;"):
        problems.append("activeCore must be published after the listener refresh")
    dest = method_body(src, "public void onDestroy()")
    if "sch.shutdownNow()" not in dest or "LEDGER.markDestroyed(generation)" not in dest:
        problems.append("onDestroy must mark the generation and shut the scheduler down when no retry is owed")
    if "sch.shutdown();" in dest:
        problems.append("onDestroy must not shut the scheduler down while a retry is owed")
    return problems


class TunRetryWiringTest(unittest.TestCase):
    def test_negative_control_missing_else_is_detected(self):
        # Contains every required method so only the missing-else property is under test.
        broken = (
            "private void runTunRetry(long cycle, long scheduleId) { coreLock.tryLock(1, null); }\n"
            "private boolean bringUp(Srv s, int myAttempt) { refreshListener(); activeCore = core; }\n"
            "public void onDestroy() { sch.shutdown(); sch.shutdownNow(); }\n"
            + "if (stopped) closeTun();\n" * 3
            + "requestTunRelease(\"x\");\n" * 9
        )
        problems = check_wiring(broken)
        self.assertTrue(any("three stopped" in p for p in problems), problems)

    def test_service_wiring_holds(self):
        problems = check_wiring(SERVICE.read_text(encoding="utf-8"))
        self.assertEqual(problems, [], "\n".join(problems))

    def test_session_010_tree_fails_the_wiring_guard(self):
        """Proves the guard detects the Session 010 gaps (run only when that tree exists)."""
        old = ROOT.parent / "in009" / "android_src" / "KingVpnService.java"
        if not old.exists():
            self.skipTest("Session 010 reference tree not present")
        problems = check_wiring(old.read_text(encoding="utf-8"))
        self.assertTrue(problems, "guard failed to detect the Session 010 wiring gaps")


if __name__ == "__main__":
    unittest.main()
