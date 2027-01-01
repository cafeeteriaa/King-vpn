"""Contract tests for Xray runtime diagnostics exposed alongside native resource telemetry."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = (ROOT / "android_src/KingXrayCoreAdapter.java").read_text(encoding="utf-8")
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")


class XrayRuntimeDiagnosticsWiring(unittest.TestCase):
    def test_adapter_exposes_immutable_runtime_snapshot(self):
        for field in ("snapshotSchemaVersion", "snapshotCapturedAtMonotonicMs", "coreId", "lifecycleState", "lifecycleStateRevision", "listenerBound", "pendingNativeOps", "pendingNativePeak",
                      "workersStarted", "workersLaunchAccepted", "workerLaunchFailures", "nativeStartInFlight", "nativeStopInFlight", "nativeQueryInFlight", "restartFailures", "queryTimeouts", "queryFailures", "startTimeouts", "stopTimeouts",
                      "nativeStartFailures", "nativeStopFailures", "verifiedStops",
                      "nativeCallCount", "nativeCallDurationTotalMs", "nativeCallDurationMaxMs",
                      "nativeCallTrueResults", "nativeCallFalseResults", "nativeCallExceptions",
                      "lastNativeCallOutcome", "lastNativeCallDurationMs",
                      "queryAdmissionRejections", "coalescedStateQueries", "nativeControllerInitialized", "lifecycle", "restartBackoff",
                      "startDeadlineMs", "stopDeadlineMs", "queryDeadlineMs",
                      "stateQueryRequests", "stateQueryNativeLaunchAttempts", "stateQueryNativeLaunchAccepted", "stateQueryRunningResults", "stateQueryStoppedResults", "stateQueryUnknownResults",
                      "stateQueryTimedOutResults", "stateQueryFailedResults",
                      "stateQueryAdmissionRejectedResults", "stateQueryPendingResults",
                      "stateQueryOutcomeTotal", "stateQueryOutcomeTotalAtLimit", "diagnostic"):
            self.assertIn('out.put("' + field + '"', ADAPTER)
        self.assertIn('out.put("lastNativeCallOutcome", measuredLastNativeCallOutcome)', ADAPTER)
        self.assertIn('out.put("lastNativeCallDurationMs", measuredLastNativeCallDurationMs)', ADAPTER)
        self.assertIn('measuredLastNativeCallOutcome = lastNativeCallOutcome.get()', ADAPTER)
        self.assertIn('measuredLastNativeCallDurationMs = lastNativeCallDurationMs.get()', ADAPTER)
        self.assertIn('lastNativeCallOutcome.set(result ? "TRUE" : "FALSE")', ADAPTER)
        self.assertIn('lastNativeCallOutcome.set("EXCEPTION")', ADAPTER)
        self.assertIn("lastNativeCallDurationMs.set(elapsedMs)", ADAPTER)
        self.assertIn("Collections.unmodifiableMap(out)", ADAPTER)
        self.assertIn("private final Object queryMetricsLock", ADAPTER)
        self.assertIn("synchronized (queryMetricsLock)", ADAPTER)
        self.assertIn("measuredQueryRequests = stateQueryRequests.get()", ADAPTER)
        self.assertIn("static boolean acquirePendingSlot(AtomicInteger pending, AtomicInteger peak)", ADAPTER)
        self.assertIn("static boolean releasePendingSlot(AtomicInteger pending)", ADAPTER)
        self.assertIn("if (!acquirePendingSlot(pendingNative, pendingNativePeak))", ADAPTER)
        self.assertIn("java.util.Map<String, Object> lifecycleSnapshot = lifecycle.diagnosticsSnapshot()", ADAPTER)
        self.assertIn('out.put("lifecycleState", lifecycleSnapshot.get("state"))', ADAPTER)
        self.assertIn('out.put("lifecycleStateRevision", lifecycleSnapshot.get("stateRevision"))', ADAPTER)
        self.assertIn('out.put("lifecycle", lifecycleSnapshot)', ADAPTER)
        self.assertIn('out.put("restartFailures", backoffSnapshot.get("consecutiveFailures"))', ADAPTER)
        self.assertIn('out.put("restartBackoff", backoffSnapshot)', ADAPTER)
        self.assertEqual(ADAPTER.count("lifecycle.diagnosticsSnapshot()"), 1)
        lifecycle = (ROOT / "android_src/KingCoreLifecycle.java").read_text(encoding="utf-8")
        for field in ("state", "currentAttempt", "lastIssuedAttempt", "lastReason", "canReleaseTun"):
            self.assertIn('out.put("' + field + '"', lifecycle)
        self.assertIn('out.put("restartBackoff", backoffSnapshot)', ADAPTER)
        self.assertEqual(ADAPTER.count("backoff.snapshot(capturedAtMs)"), 1)
        for field in ("consecutiveFailures", "baseDelayMs", "maxDelayMs",
                      "nextAllowedAtMs", "retryAfterMs", "lastFailureReason"):
            self.assertIn('out.put("' + field + '"', (ROOT / "android_src/KingStartBackoff.java").read_text(encoding="utf-8"))
        self.assertIn("final long capturedAtMs = clock.nowMs()", ADAPTER)
        self.assertIn("backoff.snapshot(capturedAtMs)", ADAPTER)
        self.assertIn("final long startedAtNanos = System.nanoTime()", ADAPTER)
        self.assertIn("nativeCallDurationMaxMs.accumulateAndGet(elapsedMs, Math::max)", ADAPTER)
        self.assertIn("nativeCallDurationTotalMs.updateAndGet", ADAPTER)
        self.assertIn("private final class NativeFutureTask extends FutureTask<Boolean>", ADAPTER)
        self.assertIn("pendingReleased.compareAndSet(false, true)", ADAPTER)
        self.assertIn("((NativeFutureTask) task).releasePending()", ADAPTER)
        for field in ("startDeadlineMs", "stopDeadlineMs", "queryDeadlineMs"):
            self.assertIn('out.put("' + field + '"', ADAPTER)
        self.assertIn("boolean listenerBound()", ADAPTER)
        self.assertIn('lastDiagnostic = describe("could not start native worker", startError)', ADAPTER)

    def test_service_exposes_xray_snapshot_without_changing_lifecycle(self):
        self.assertIn('out.put("xrayRuntime", xrayCore.runtimeSnapshot())', SERVICE)
        self.assertIn("private final KingXrayCoreAdapter xrayCore", SERVICE)
        self.assertIn("public Map<String, Object> getResourceSnapshot()", SERVICE)
        self.assertIn('out.put("tunOwnership", LEDGER.snapshot(generation))', SERVICE)
        self.assertIn('out.put("tunReleaseRetry", tunRetry.snapshot(android.os.SystemClock.elapsedRealtime()))', SERVICE)
        retry = (ROOT / "android_src/KingTunReleaseRetry.java").read_text(encoding="utf-8")
        for field in ("state", "pending", "cycle", "attempts", "nextDelayMs", "lastReason", "lastAction"):
            self.assertIn('out.put("' + field + '"', retry)
        self.assertIn("Collections.unmodifiableMap(out)", retry)
        ledger = (ROOT / "android_src/KingTunGenerationLedger.java").read_text(encoding="utf-8")
        for field in ("generationLive", "tunOwner", "nativeOwner", "nativeState",
                      "ownsTun", "ownsNativeCore", "orphanedTun", "orphanedNativeCore",
                      "generationDestroyed", "nativeHeldByOther",
                      "mayAttemptRelease"):
            self.assertIn('out.put("' + field + '"', ledger)
        self.assertIn("Collections.unmodifiableMap(out)", ledger)


if __name__ == "__main__":
    unittest.main()
