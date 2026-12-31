package com.kingvpn.king_vpn;

/** Plain-Java checks for KingCoreLifecycle. Run by test/test_core_lifecycle_contract.py. */
public final class KingCoreLifecycleCheck {
    private static int checks = 0;

    private static void expect(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("check failed: " + what);
    }

    public static void main(String[] args) throws Exception {
        // Normal start, run, stop, confirmed.
        KingCoreLifecycle lc = new KingCoreLifecycle();
        expect(lc.canReleaseTun(), "idle may release (nothing held)");
        expect(((Number) lc.diagnosticsSnapshot().get("stateRevision")).longValue() == 0L,
                "initial lifecycle revision is zero");
        expect(lc.transitionCount() == 0L, "initial accepted transition count is zero");
        expect(lc.stateRevision() == 0L, "initial lifecycle revision accessor is zero");
        expect("IDLE".equals(lc.diagnosticsSnapshot().get("state"))
                        && Boolean.TRUE.equals(lc.diagnosticsSnapshot().get("canReleaseTun"))
                        && Boolean.FALSE.equals(lc.diagnosticsSnapshot().get("hasActiveAttempt")),
                "idle diagnostic snapshot reports a releasable inactive runtime");
        expect(Boolean.TRUE.equals(lc.diagnosticsSnapshot().get("canStart")),
                "idle snapshot exposes start admission");
        expect(Boolean.FALSE.equals(lc.diagnosticsSnapshot().get("requiresNativeVerification")),
                "idle snapshot does not require native verification");
        expect(lc.beginStart(), "start from idle");
        long a1 = lc.currentAttempt();
        expect(((Number) lc.diagnosticsSnapshot().get("stateRevision")).longValue() == 1L,
                "beginStart advances lifecycle revision");
        expect(lc.transitionCount() == 1L, "beginStart increments accepted transition count");
        expect(lc.stateRevision() == 1L, "state revision accessor follows accepted transitions");
        java.util.Map<String, Object> startingSnapshot = lc.diagnosticsSnapshot();
        expect("STARTING".equals(startingSnapshot.get("state"))
                        && Boolean.TRUE.equals(startingSnapshot.get("isTransitioning"))
                        && Boolean.TRUE.equals(startingSnapshot.get("hasActiveAttempt"))
                        && Boolean.FALSE.equals(startingSnapshot.get("canReleaseTun")),
                "starting diagnostic snapshot reports active transition and retained TUN");
        expect(!lc.canReleaseTun(), "TUN held while starting");
        expect(!lc.beginStart(), "second start refused while starting");
        expect(((Number) lc.diagnosticsSnapshot().get("stateRevision")).longValue() == 1L,
                "rejected transition does not advance lifecycle revision");
        expect(lc.transitionCount() == 1L, "rejected transition does not advance accepted transition count");
        expect(lc.startSucceeded(a1), "start succeeds for current attempt");
        expect(lc.lastReason().isEmpty(), "successful start clears lifecycle diagnostics");
        expect(lc.state() == KingCoreLifecycle.State.RUNNING, "running state");
        expect(lc.stateRevision() == 2L, "running state revision accessor advances");
        expect(Boolean.TRUE.equals(lc.diagnosticsSnapshot().get("hasActiveAttempt"))
                        && Boolean.FALSE.equals(lc.diagnosticsSnapshot().get("isTransitioning")),
                "running diagnostic snapshot reports active non-transitioning runtime");
        expect(((Number) lc.diagnosticsSnapshot().get("stateRevision")).longValue() == 2L,
                "start success advances lifecycle revision");
        expect(lc.requestStop(), "stop from running");
        expect(!lc.canReleaseTun(), "TUN held until stop confirmed");
        expect(lc.stopConfirmed(), "stop confirmed");
        expect(lc.lastReason().isEmpty(), "successful stop clears stale lifecycle diagnostics");
        expect(((Number) lc.diagnosticsSnapshot().get("stateRevision")).longValue() == 4L,
                "request and confirmation each advance lifecycle revision");
        expect(lc.transitionCount() == 4L, "all four accepted lifecycle transitions are counted");
        expect(lc.canReleaseTun(), "TUN releasable after confirmed stop");
        expect(lc.stateRevision() == 4L, "confirmed stop exposes the final transition revision");
        expect(Boolean.TRUE.equals(lc.diagnosticsSnapshot().get("isTerminal"))
                        && Boolean.FALSE.equals(lc.diagnosticsSnapshot().get("hasActiveAttempt")),
                "stopped diagnostic snapshot reports terminal inactive runtime");
        boolean immutableSnapshot = false;
        try { startingSnapshot.put("state", "CORRUPTED"); }
        catch (UnsupportedOperationException expected) { immutableSnapshot = true; }
        expect(immutableSnapshot && "STARTING".equals(startingSnapshot.get("state")),
                "published diagnostic snapshots are immutable and stable");

        // Restart after confirmed stop yields a fresh, larger attempt id.
        expect(lc.beginStart(), "restart after stopped");
        long a2 = lc.currentAttempt();
        expect(a2 > a1, "attempt ids are never reused");

        // Stale result from a superseded attempt is ignored.
        expect(!lc.startSucceeded(a1), "stale success ignored");
        expect(lc.requestStop(), "stop during starting cancels attempt");
        expect(!lc.startSucceeded(a2), "late success after cancel ignored");
        expect(!lc.startFailed(a2, true, "late"), "late failure after cancel ignored");
        expect(lc.state() == KingCoreLifecycle.State.STOPPING, "still stopping");
        expect(lc.stopConfirmed(), "stop confirmed after cancel");

        // Timeout while stopping: TUN retained, restart refused until verified.
        expect(lc.beginStart(), "start after stop");
        long a3 = lc.currentAttempt();
        expect(lc.startSucceeded(a3), "running");
        expect(lc.requestStop(), "stop");
        expect(lc.stopTimedOut("native stop hung"), "stop timed out");
        expect(lc.state() == KingCoreLifecycle.State.UNCERTAIN, "uncertain after timeout");
        expect(!lc.canReleaseTun(), "TUN retained when uncertain");
        expect(!lc.beginStart(), "restart refused while uncertain");
        expect(!lc.confirmNativeStopped(true), "uncertain stays uncertain while native still runs");
        expect(lc.state() == KingCoreLifecycle.State.UNCERTAIN, "state preserved while native runs");
        expect(!lc.canReleaseTun(), "TUN retained while native still runs");
        expect(lc.confirmNativeStopped(false), "recovery after native evidence shows stopped");
        expect(lc.canReleaseTun(), "TUN releasable after recovery");
        expect(lc.beginStart(), "restart allowed after recovery");

        // Start failure with confirmed native stop -> FAILED, TUN releasable.
        long a4 = lc.currentAttempt();
        expect(lc.startFailed(a4, true, "bad config"), "start failure confirmed stopped");
        expect(lc.state() == KingCoreLifecycle.State.FAILED, "failed state");
        expect(lc.canReleaseTun(), "TUN releasable after confirmed failed start");
        expect(lc.lastReason().equals("bad config"), "failure reason preserved");

        // Start timeout with native still possibly alive -> UNCERTAIN, not released.
        expect(lc.beginStart(), "start after failure");
        long a5 = lc.currentAttempt();
        expect(lc.startFailed(a5, false, "timed out"), "start timed out, native unknown");
        expect(lc.state() == KingCoreLifecycle.State.UNCERTAIN, "uncertain after start timeout");
        expect(!lc.canReleaseTun(), "TUN retained after uncertain start");

        // Operations that do not apply are rejected cleanly.
        KingCoreLifecycle fresh = new KingCoreLifecycle();
        expect(!fresh.requestStop(), "stop on idle is a no-op");
        expect(!fresh.stopConfirmed(), "confirm on idle is a no-op");
        expect(!fresh.confirmNativeStopped(false), "recover on idle is a no-op");
        expect(!fresh.confirmNativeStopped(true), "recover on idle ignores evidence");
        expect(fresh.beginStart(), "fresh start");
        expect(!fresh.stopTimedOut("x"), "timeout while starting is not a stop timeout");
        expect(!fresh.startSucceeded(999L), "unknown attempt ignored");

        // Idempotent stop: a second stop while stopping is not a transition.
        KingCoreLifecycle twice = new KingCoreLifecycle();
        expect(twice.beginStart(), "start for double-stop case");
        expect(twice.startSucceeded(twice.currentAttempt()), "running for double-stop case");
        expect(twice.requestStop(), "first stop transitions");
        expect(!twice.requestStop(), "second stop while stopping is not a transition");
        expect(twice.state() == KingCoreLifecycle.State.STOPPING, "still stopping after repeated stop");
        expect(twice.stopConfirmed(), "stop confirmed after repeated stop");

        // Uncertain recovery never releases TUN on an unverified confirmation.
        KingCoreLifecycle unc = new KingCoreLifecycle();
        expect(unc.beginStart(), "start for uncertain case");
        expect(unc.startFailed(unc.currentAttempt(), false, "start hung"), "uncertain from start hang");
        expect(!unc.confirmNativeStopped(true), "evidence of running blocks recovery");
        expect(!unc.canReleaseTun(), "TUN retained after evidence of running");
        expect(Boolean.FALSE.equals(unc.diagnosticsSnapshot().get("canStart")),
                "uncertain snapshot does not advertise start admission");
        expect(Boolean.TRUE.equals(unc.diagnosticsSnapshot().get("requiresNativeVerification")),
                "uncertain snapshot requires native verification");
        expect(!unc.beginStart(), "start refused while uncertain");
        expect(unc.confirmNativeStopped(false), "recovery only with stopped evidence");
        expect(unc.beginStart(), "start allowed after evidence-based recovery");

        // Exhaustion must fail closed; a stale callback ID is never reused.
        KingCoreLifecycle exhausted = new KingCoreLifecycle();
        java.lang.reflect.Field issuedField = KingCoreLifecycle.class.getDeclaredField("lastIssuedAttempt");
        issuedField.setAccessible(true);
        issuedField.setLong(exhausted, Long.MAX_VALUE);
        expect(!exhausted.beginStart(), "attempt ID exhaustion refuses a new start");
        expect(exhausted.state() == KingCoreLifecycle.State.IDLE
                        && exhausted.currentAttempt() == 0L
                        && exhausted.lastReason().contains("exhausted"),
                "failed attempt allocation leaves lifecycle idle and unowned");

        KingCoreLifecycle revisionSaturated = new KingCoreLifecycle();
        java.lang.reflect.Field revisionField = KingCoreLifecycle.class.getDeclaredField("stateRevision");
        revisionField.setAccessible(true);
        revisionField.setLong(revisionSaturated, Long.MAX_VALUE);
        java.lang.reflect.Field transitionCountField = KingCoreLifecycle.class.getDeclaredField("transitionCount");
        transitionCountField.setAccessible(true);
        transitionCountField.setLong(revisionSaturated, Long.MAX_VALUE);
        expect(revisionSaturated.beginStart(), "state transition remains available at revision saturation");
        expect(((Number) revisionSaturated.diagnosticsSnapshot().get("stateRevision")).longValue()
                        == Long.MAX_VALUE,
                "lifecycle revision saturates instead of wrapping negative");
        expect(revisionSaturated.transitionCount() == Long.MAX_VALUE,
                "accepted transition counter saturates instead of wrapping negative");

        KingStartBackoff saturatedBackoff = new KingStartBackoff();
        java.lang.reflect.Field failuresField = KingStartBackoff.class.getDeclaredField("consecutiveFailures");
        failuresField.setAccessible(true);
        failuresField.setInt(saturatedBackoff, Integer.MAX_VALUE);
        saturatedBackoff.recordFailure(Long.MAX_VALUE, "counter-boundary");
        expect(saturatedBackoff.failures() == Integer.MAX_VALUE,
                "restart failure counter saturates instead of wrapping");
        expect(saturatedBackoff.retryAfterMs(Long.MAX_VALUE) == 0L
                        && saturatedBackoff.lastReason().equals("counter-boundary"),
                "saturated restart backoff remains bounded and observable");

        System.out.println("KingCoreLifecycleCheck OK: " + checks + " checks");
    }
}
