"""Static guards for the generation-ownership wiring in KingVpnService.java.

These are text guards, not a run. They do not prove runtime behaviour on Android. Each guard has
a negative control: a mutated copy of the source must fail the guard, so a guard that cannot
detect its own violation is caught here.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")


def _section(src, start, end):
    i = src.find(start)
    if i < 0:
        return None
    j = src.find(end, i + len(start))
    return src[i:j] if j > 0 else None


def _before(text, first, second):
    """True when both anchors exist and `first` comes before `second`. Missing anchors are False."""
    a, b = text.find(first), text.find(second)
    return a >= 0 and b >= 0 and a < b


def _check_wiring(src):
    """Returns the list of violated guards for the given service source text."""
    problems = []
    if "private static final KingTunGenerationLedger LEDGER" not in src:
        problems.append("ledger field missing")
    if "private final long generation = LEDGER.open();" not in src:
        problems.append("generation not issued per Service object")
    release_close = _section(src, "private boolean releaseTunLocked()", "private void saveState()")
    if release_close is None or release_close.count("closeQuietly(owned);") != 1:
        problems.append("owned TUN descriptor is not closed exactly once by releaseTunLocked")
    elif not _before(release_close, "tun = null;", "closeQuietly(owned);"):
        problems.append("TUN field is not detached before closing its owned descriptor")
    if "KingTunGenerationLedger.Decision d = LEDGER.releaseTun(generation, true);" not in src:
        problems.append("releaseTunLocked does not go through the ledger")

    run = _section(src, "private void runTunRetry(long cycle, long scheduleId)", "/** Schedule the next watchdog tick")
    if run is None:
        problems.append("runTunRetry(long cycle) missing")
    else:
        idle = _section(run, "if (!tunRetry.isPending())", "boolean locked = false;")
        if idle is None or "if (serviceDestroyed) shutdownSchedulerIfIdleAfterDestroy();" not in idle:
            problems.append("destroyed service does not retire scheduler when a queued retry is already terminal")
        if "if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;" not in run:
            problems.append("retry does not reject a stale cycle and schedule")
        if not _before(run, "LEDGER.mayAttemptRelease(generation)", "stopCoreNow()"):
            problems.append("retry does not check ownership before the native stop")
        if "shutdownSchedulerIfIdleAfterDestroy();" not in run:
            problems.append("retry completion does not preserve scheduler until in-flight starts drain")
        if "scheduler = null;" in run or "s.shutdown();" in run:
            problems.append("retry completion bypasses centralized in-flight scheduler shutdown")
        stale = _section(run, "if (staleOwner)", "long now =")
        if stale is None or "shutdownSchedulerIfNoStartInFlightAfterDestroy();" not in stale:
            problems.append("stale-owner retry does not retire scheduler after in-flight starts drain")

    bring = _section(src, "private boolean bringUp(Srv s, int myAttempt)", "private boolean tunOwned()")
    if bring is None or "LEDGER.claimTun(generation)" not in bring:
        problems.append("bringUp does not claim the TUN")
    elif not _before(bring, "LEDGER.claimTun(generation)", "establish(s.remark)"):
        problems.append("TUN claimed after establish")
    if bring is None or not _before(bring, "LEDGER.startNative(generation)", "core.start("):
        problems.append("native start not gated by the ledger before core.start")

    stop = _section(src, "private boolean stopCoreNow()", "/** Worker-side start of one attempt") \
        or _section(src, "private boolean stopCoreNow()", "    /**\n     * Worker-side start")
    if stop is None or "Thread t = new Thread" not in stop:
        problems.append("stopCoreNow body not found")
    else:
        head, thread_part = stop.split("Thread t = new Thread", 1)
        if "LEDGER.nativeHeldByOther(generation)" not in head:
            problems.append("stopCoreNow may stop a core held by another generation")
        unfence = "                synchronized (tunLock) {\n                    coreStopping = false;\n"
        if unfence not in thread_part:
            problems.append("unfence block of the async stop not found")
        elif not _before(thread_part,
                         "LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.STOPPED)",
                         unfence):
            problems.append("async stop recorded after the core is unfenced")

    if "LEDGER.markDestroyed(generation);" not in src:
        problems.append("onDestroy does not mark the generation")
    destroy = _section(src, "public void onDestroy()", "super.onDestroy();")
    if destroy is None:
        problems.append("onDestroy body missing")
    else:
        if "boolean releaseMayBeNeeded = LEDGER.mayAttemptRelease(generation);" not in destroy:
            problems.append("onDestroy does not snapshot ledger release ownership")
        if "boolean cleanupMayBeNeeded = releaseMayBeNeeded || inFlight.get() != 0;" not in destroy:
            problems.append("onDestroy does not preserve scheduler for an in-flight start")
        if "if (sch == null && cleanupMayBeNeeded)" not in destroy:
            problems.append("onDestroy does not restore scheduler for pending cleanup")
        if "if (sch != null && cleanupMayBeNeeded)" not in destroy:
            problems.append("onDestroy does not preserve scheduler for owned TUN or in-flight start")
        if "synchronized (schedulerLock)" not in destroy:
            problems.append("onDestroy scheduler access is not serialized")
        worker_section = _section(destroy, "synchronized (workerLock)", "boolean fallbackStop")
        if worker_section is None or "execute(this::stopEverything)" in worker_section:
            problems.append("onDestroy dispatches lock-taking cleanup while holding workerLock")
    sched = _section(src, "private void scheduleTask(Runnable task, int delaySec)", "/** جدید: cancels the pending tick.")
    if sched is None or "if (serviceDestroyed) return;" not in sched:
        problems.append("scheduleTask may create an executor after onDestroy")
    if sched is not None and "synchronized (schedulerLock)" not in sched:
        problems.append("watchdog replacement is not serialized with scheduler teardown")
    stop_watchdog = _section(src, "private void stopWatchdog()", "/**\n     * WATCHDOG SELF-KILL FIX:")
    if stop_watchdog is None or "synchronized (schedulerLock)" not in stop_watchdog:
        problems.append("watchdog cancellation is not serialized with scheduler teardown")
    # Scheduler shutdown is centralized: a destroyed service may keep the executor
    # while an in-flight start or TUN release is unresolved, then close it only after
    # the descriptor and process ledger both prove this generation owns nothing.
    shutdown = _section(src, "private void shutdownSchedulerIfIdleAfterDestroy()", "private boolean tunOwned()")
    if shutdown is None:
        problems.append("destroyed-service idle scheduler shutdown helper missing")
    else:
        for guard, message in [
            ("!serviceDestroyed", "scheduler shutdown is not limited to destroyed services"),
            ("inFlight.get() != 0", "scheduler may shut down while a start is in flight"),
            ("tunOwned()", "scheduler may shut down while a local TUN is owned"),
            ("LEDGER.mayAttemptRelease(generation)", "scheduler may shut down while ledger release is owed"),
            ("s.shutdown()", "idle destroyed-service scheduler is not shut down"),
            ("synchronized (schedulerLock)", "idle scheduler shutdown is not serialized"),
        ]:
            if guard not in shutdown:
                problems.append(message)
    stop_all = _section(src, "private void stopEverything()", "private boolean closeTun()")
    if stop_all is None or "shutdownSchedulerIfIdleAfterDestroy();" not in stop_all:
        problems.append("stopEverything does not retire the idle destroyed-service scheduler")
    start_finally = _section(src, "private boolean bringUp(Srv s, int myAttempt)", "private boolean tunOwned()")
    if start_finally is None or "shutdownSchedulerIfIdleAfterDestroy();" not in start_finally:
        problems.append("in-flight start completion does not re-check destroyed scheduler shutdown")
    return problems


class TunGenerationWiringTest(unittest.TestCase):
    def test_service_wiring_satisfies_every_guard(self):
        self.assertEqual(_check_wiring(SERVICE), [])

    def test_negative_control_stale_cycle_guard_is_detected(self):
        # Mutate the guard inside runTunRetry itself. A global replace can hit an
        # earlier scheduling guard and leave the retry guard intact, creating a
        # false-positive negative control.
        run = _section(SERVICE, "private void runTunRetry(long cycle, long scheduleId)",
                       "/** Schedule the next watchdog tick")
        self.assertIsNotNone(run)
        guard = "if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;"
        self.assertGreaterEqual(run.count(guard), 2)
        mutated_run = run.replace(guard, "")
        self.assertNotEqual(run, mutated_run)
        mutated = SERVICE.replace(run, mutated_run, 1)
        self.assertIn("retry does not reject a stale cycle and schedule", _check_wiring(mutated))

    def test_negative_control_terminal_retry_does_not_leak_destroyed_scheduler(self):
        run = _section(SERVICE, "private void runTunRetry(long cycle, long scheduleId)",
                       "/** Schedule the next watchdog tick")
        self.assertIsNotNone(run)
        idle = _section(run, "if (!tunRetry.isPending())", "boolean locked = false;")
        self.assertIsNotNone(idle)
        mutated_idle = idle.replace(
            "if (serviceDestroyed) shutdownSchedulerIfIdleAfterDestroy();", "", 1)
        self.assertNotEqual(idle, mutated_idle)
        mutated_run = run.replace(idle, mutated_idle, 1)
        mutated = SERVICE.replace(run, mutated_run, 1)
        self.assertIn(
            "destroyed service does not retire scheduler when a queued retry is already terminal",
            _check_wiring(mutated))

    def test_watchdog_replacement_and_cancellation_are_serialized(self):
        schedule = _section(SERVICE, "private void scheduleTask(Runnable task, int delaySec)",
                            "/**\n     * WATCHDOG SELF-KILL FIX:")
        stop = _section(SERVICE, "private void stopWatchdog()", "/**\n     * WATCHDOG SELF-KILL FIX:")
        self.assertIsNotNone(schedule)
        self.assertIsNotNone(stop)
        self.assertIn("synchronized (schedulerLock)", schedule)
        self.assertIn("previous.cancel(false)", schedule)
        self.assertIn("synchronized (schedulerLock)", stop)
        self.assertIn("f.cancel(false)", stop)

    def test_negative_control_watchdog_replacement_outside_lock_is_detected(self):
        schedule = _section(SERVICE, "private void scheduleTask(Runnable task, int delaySec)",
                            "/**\n     * WATCHDOG SELF-KILL FIX:")
        self.assertIsNotNone(schedule)
        mutated_schedule = schedule.replace("synchronized (schedulerLock)", "/* lock removed */", 1)
        mutated = SERVICE.replace(schedule, mutated_schedule, 1)
        self.assertNotEqual(_check_wiring(SERVICE), _check_wiring(mutated))

    def test_negative_control_watchdog_cancellation_outside_lock_is_detected(self):
        stop = _section(SERVICE, "private void stopWatchdog()", "/**\n     * WATCHDOG SELF-KILL FIX:")
        self.assertIsNotNone(stop)
        mutated_stop = stop.replace("synchronized (schedulerLock)", "/* lock removed */", 1)
        mutated = SERVICE.replace(stop, mutated_stop, 1)
        self.assertNotEqual(_check_wiring(SERVICE), _check_wiring(mutated))

    def test_negative_control_release_close_bypass_is_detected(self):
        release_start = "private boolean releaseTunLocked()"
        release_end = "private void saveState()"
        start = SERVICE.index(release_start)
        end = SERVICE.index(release_end, start)
        mutated = SERVICE[:start] + SERVICE[start:end].replace("closeQuietly(owned);", "// close omitted", 1) + SERVICE[end:]
        self.assertIn("owned TUN descriptor is not closed exactly once by releaseTunLocked", _check_wiring(mutated))

    def test_negative_control_bypassing_the_ledger_is_detected(self):
        mutated = SERVICE.replace("KingTunGenerationLedger.Decision d = LEDGER.releaseTun(generation, true);",
                                  "KingTunGenerationLedger.Decision d = KingTunGenerationLedger.Decision.ALLOWED;", 1)
        self.assertIn("releaseTunLocked does not go through the ledger", _check_wiring(mutated))

    def test_negative_control_no_claim_is_detected(self):
        mutated = SERVICE.replace("LEDGER.claimTun(generation)", "KingTunGenerationLedger.Decision.ALLOWED", 1)
        self.assertIn("bringUp does not claim the TUN", _check_wiring(mutated))

    def test_negative_control_claim_after_establish_is_detected(self):
        mutated = SERVICE.replace("            KingTunGenerationLedger.Decision claim = LEDGER.claimTun(generation);\n", "", 1)
        mutated = mutated.replace("            if (fd == null) {\n                LEDGER.releaseTun(generation, true); // claimed",
                                  "            KingTunGenerationLedger.Decision claim = LEDGER.claimTun(generation);\n"
                                  "            if (fd == null) {\n                LEDGER.releaseTun(generation, true); // claimed", 1)
        self.assertIn("TUN claimed after establish", _check_wiring(mutated))

    def test_negative_control_late_stop_record_is_detected(self):
        early = "                if (!stillRunning) LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.STOPPED);\n"
        self.assertEqual(SERVICE.count(early), 1)
        mutated = SERVICE.replace(early, "", 1)
        mutated = mutated.replace("                synchronized (tunLock) {\n                    coreStopping = false;\n",
                                  "                synchronized (tunLock) {\n                    coreStopping = false;\n"
                                  + early, 1)
        self.assertIn("async stop recorded after the core is unfenced", _check_wiring(mutated))

    def test_negative_control_destroy_drops_owned_scheduler_is_detected(self):
        mutated = SERVICE.replace("if (sch != null && cleanupMayBeNeeded) {",
                                  "if (sch != null && releaseMayBeNeeded) {", 1)
        self.assertIn("onDestroy does not preserve scheduler for owned TUN or in-flight start",
                      _check_wiring(mutated))

    def test_negative_control_destroy_drops_inflight_start_scheduler_is_detected(self):
        mutated = SERVICE.replace(
            "boolean cleanupMayBeNeeded = releaseMayBeNeeded || inFlight.get() != 0;",
            "boolean cleanupMayBeNeeded = releaseMayBeNeeded;", 1)
        self.assertIn("onDestroy does not preserve scheduler for an in-flight start",
                      _check_wiring(mutated))

    def test_negative_control_retry_cannot_shutdown_scheduler_while_start_is_inflight(self):
        run = _section(SERVICE, "private void runTunRetry(long cycle, long scheduleId)", "/** Schedule the next watchdog tick")
        self.assertIsNotNone(run)
        mutated_run = run.replace("shutdownSchedulerIfIdleAfterDestroy();", "/* shutdown hook removed */")
        mutated = SERVICE.replace(run, mutated_run, 1)
        self.assertIn("retry completion does not preserve scheduler until in-flight starts drain",
                      _check_wiring(mutated))

    def test_negative_control_stale_owner_scheduler_waits_for_inflight_drain(self):
        run = _section(SERVICE, "private void runTunRetry(long cycle, long scheduleId)", "/** Schedule the next watchdog tick")
        self.assertIsNotNone(run)
        mutated_run = run.replace("shutdownSchedulerIfNoStartInFlightAfterDestroy();", "/* stale-owner shutdown removed */")
        mutated = SERVICE.replace(run, mutated_run, 1)
        self.assertIn("stale-owner retry does not retire scheduler after in-flight starts drain",
                      _check_wiring(mutated))

    def test_negative_control_destroyed_scheduler_shutdown_hook_is_detected(self):
        stop_all = _section(SERVICE, "private void stopEverything()", "private boolean closeTun()")
        self.assertIsNotNone(stop_all)
        mutated_stop = stop_all.replace("shutdownSchedulerIfIdleAfterDestroy();", "// shutdown hook removed", 1)
        mutated = SERVICE.replace(stop_all, mutated_stop, 1)
        self.assertIn("stopEverything does not retire the idle destroyed-service scheduler",
                      _check_wiring(mutated))

    def test_negative_control_native_start_ungated_is_detected(self):
        mutated = SERVICE.replace("LEDGER.startNative(generation)", "KingTunGenerationLedger.Decision.ALLOWED", 1)
        self.assertIn("native start not gated by the ledger before core.start", _check_wiring(mutated))


    def test_missing_local_fd_does_not_bypass_process_ledger_release(self):
        release = _section(SERVICE, "private boolean releaseTunLocked()", "private void saveState()")
        retry = _section(SERVICE, "private void runTunRetry(long cycle, long scheduleId)", "/** Schedule the next watchdog tick")
        request = _section(SERVICE, "private void requestTunRelease(String reason)", "/**")
        self.assertIsNotNone(release)
        self.assertIn("LEDGER.mayAttemptRelease(generation)", release)
        self.assertIn("LEDGER.releaseTun(generation, true)", release)
        self.assertIn("if (!LEDGER.mayAttemptRelease(generation))", retry)
        self.assertIn("boolean verified = stopCoreNow();", retry)
        self.assertIn("if (!tunOwned() && !LEDGER.mayAttemptRelease(generation)) return;", request)


if __name__ == "__main__":
    unittest.main()
