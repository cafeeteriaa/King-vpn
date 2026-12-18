"""Source contracts for the Session 007 Xray ownership, deadline and backoff wiring.

These are textual contracts for Android-only files (KingVpnService.java) that cannot be compiled
in this environment. They guard the decisions; they do NOT prove the Service compiles or runs.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


class XrayDeadlineContract(unittest.TestCase):
    def test_service_treats_uncertain_as_tun_owned_in_every_release_decision(self):
        service = read("android_src/KingVpnService.java")
        self.assertEqual(service.count('stillRunning = core.isRunning() || "UNCERTAIN".equals(core.lifecycleState());'), 2)
        self.assertIn('final boolean uncertain = "UNCERTAIN".equals(core.lifecycleState());', service)
        self.assertIn("if (!running && !uncertain) {", service)

    def test_service_watchdog_never_fails_over_on_uncertain_state(self):
        service = read("android_src/KingVpnService.java")
        probe = service.index("ProbeResult pr = coreUp ? probeResult() : ProbeResult.HARD_FAIL;")
        gate = service.index('if ("UNCERTAIN".equals(core.lifecycleState())) {')
        self.assertLess(gate, probe, "UNCERTAIN gate must come before the probe decision")

    def test_adapter_routes_every_blocking_native_call_through_a_deadline(self):
        adapter = read("android_src/KingXrayCoreAdapter.java")
        self.assertIn("private static boolean await(FutureTask<Boolean> task, long deadlineMs)", adapter)
        self.assertIn("return task.get(deadlineMs, TimeUnit.MILLISECONDS);", adapter)
        self.assertIn("await(task, startDeadlineMs)", adapter)
        self.assertIn("await(query, queryDeadlineMs)", adapter)
        self.assertIn("await(stopping, Math.max(1L, untilMs - System.currentTimeMillis()))", adapter)
        self.assertIn("if (isRunning()) {", adapter)  # pre-start check goes through the deadline-bound query

    def test_adapter_publishes_at_most_one_mutating_call_and_coalesces_queries(self):
        adapter = read("android_src/KingXrayCoreAdapter.java")
        self.assertIn("private volatile FutureTask<Boolean> inFlightStart;", adapter)
        self.assertIn("private volatile FutureTask<Boolean> inFlightStop;", adapter)
        self.assertIn("if (inFlightQuery == null || inFlightQuery.isDone()) {", adapter)
        self.assertIn("if (mutatingPending()) {", adapter)
        self.assertIn("publishLock.lock();", adapter)

    def test_adapter_refuses_new_native_work_while_an_earlier_call_is_pending(self):
        adapter = read("android_src/KingXrayCoreAdapter.java")
        self.assertIn("if (pendingNative.get() > 0) {", adapter)
        self.assertLess(adapter.index("if (pendingNative.get() > 0) {"),
                        adapter.index("if (!recoverIfUncertain()) return false;"))

    def test_backoff_class_is_copied_to_the_android_tree(self):
        prepare = read("prepare_android.py")
        self.assertIn("shutil.copy('android_src/KingStartBackoff.java', ja)", prepare)
        self.assertIn("shutil.copy('android_src/KingCoreLifecycle.java', ja)", prepare)

    def test_core_adapter_default_keeps_legacy_cores_unchanged(self):
        contract = read("android_src/KingCoreAdapter.java")
        self.assertIn('default String lifecycleState() { return "UNKNOWN"; }', contract)


    def test_service_lifecycle_and_tun_release_deadlines_use_monotonic_time(self):
        service = read("android_src/KingVpnService.java")
        self.assertIn("import android.os.SystemClock;", service)
        self.assertIn("long deadline = SystemClock.elapsedRealtime() + BRING_UP_TIMEOUT_MS;", service)
        self.assertIn("long remaining = deadline - SystemClock.elapsedRealtime();", service)
        self.assertIn("long switchDeadline = SystemClock.elapsedRealtime() + 1500L;", service)
        self.assertIn("long until = SystemClock.elapsedRealtime() + 1500L;", service)
        self.assertIn("final long now = SystemClock.elapsedRealtime();", service)
        self.assertIn("boolean started = tunRetry.request(now, reason);", service)
        self.assertIn("long now = SystemClock.elapsedRealtime();", service)
        self.assertIn("KingTunReleaseRetry.Action action = tunRetry.onAttempt(now, locked, released);", service)
        # Wall-clock time remains appropriate for persisted event timestamps, not deadlines.
        self.assertIn("STARTUP_PROBE_TIMEOUT_MS * 4L, System.currentTimeMillis()", service)


    def test_xray_adapter_stop_deadlines_use_monotonic_android_clock(self):
        adapter = read("android_src/KingXrayCoreAdapter.java")
        self.assertIn("import android.os.SystemClock;", adapter)
        self.assertIn("this(service, listener, SystemClock::elapsedRealtime,", adapter)
        self.assertIn("if (SystemClock.elapsedRealtime() >= untilMs) return false;", adapter)
        self.assertIn("final long untilMs = SystemClock.elapsedRealtime() + stopDeadlineMs;", adapter)
        self.assertIn("untilMs - SystemClock.elapsedRealtime()", adapter)
        self.assertNotIn("System.currentTimeMillis()", adapter)


if __name__ == "__main__":
    unittest.main()
