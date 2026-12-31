package com.kingvpn.king_vpn;

/**
 * Pure state machine for one core runtime's lifecycle. It holds no Android objects
 * and performs no I/O; the service feeds it observed outcomes and asks it what is
 * allowed. Invariants:
 *  - the TUN descriptor may be released only when no native runtime can still use it
 *    (state IDLE, STOPPED, or FAILED with a confirmed native stop);
 *  - a start is refused while the previous runtime is UNCERTAIN;
 *  - results from superseded attempts are ignored;
 *  - an attempt id is never reused, so a late result cannot touch a newer attempt.
 */
public final class KingCoreLifecycle {
    public enum State { IDLE, STARTING, RUNNING, STOPPING, STOPPED, FAILED, UNCERTAIN }

    private State state = State.IDLE;
    private long currentAttempt = 0L;
    private long lastIssuedAttempt = 0L;
    /** Monotonic revision of accepted lifecycle state transitions (not rejected requests). */
    private long stateRevision = 0L;
    /** Number of accepted state transitions; saturates rather than wrapping. */
    private long transitionCount = 0L;
    /** Rejected requests and stale native callbacks are counted without changing lifecycle state. */
    private long rejectedStartRequests = 0L;
    private long rejectedStopRequests = 0L;
    private long staleStartResults = 0L;
    private long nativeStillRunningConfirmations = 0L;
    private String lastReason = "";

    private static long incrementSaturated(long value) {
        return value == Long.MAX_VALUE ? value : value + 1L;
    }

    public synchronized State state() { return state; }
    public synchronized long currentAttempt() { return currentAttempt; }
    public synchronized String lastReason() { return lastReason; }
    public synchronized long transitionCount() { return transitionCount; }

    private void recordTransition() {
        if (stateRevision != Long.MAX_VALUE) stateRevision++;
        if (transitionCount != Long.MAX_VALUE) transitionCount++;
    }

    /** Starts a new attempt. Refused while running, starting, stopping, or uncertain. */
    public synchronized boolean beginStart() {
        if (state == State.UNCERTAIN) {
            rejectedStartRequests = incrementSaturated(rejectedStartRequests);
            lastReason = "runtime state uncertain; start refused";
            return false;
        }
        if (state == State.STARTING || state == State.RUNNING || state == State.STOPPING) {
            rejectedStartRequests = incrementSaturated(rejectedStartRequests);
            lastReason = "runtime busy in state " + state;
            return false;
        }
        // Attempt IDs fence late native callbacks. Never wrap and reuse an ID.
        if (lastIssuedAttempt == Long.MAX_VALUE) {
            rejectedStartRequests = incrementSaturated(rejectedStartRequests);
            lastReason = "attempt id space exhausted; start refused";
            return false;
        }
        lastIssuedAttempt++;
        currentAttempt = lastIssuedAttempt;
        state = State.STARTING;
        recordTransition();
        lastReason = "";
        return true;
    }

    /** Native start returned and the tunnel was verified. Stale attempts are ignored. */
    public synchronized boolean startSucceeded(long attempt) {
        if (state != State.STARTING || attempt != currentAttempt) {
            staleStartResults = incrementSaturated(staleStartResults);
            return false;
        }
        state = State.RUNNING;
        recordTransition();
        // A committed start is a clean lifecycle outcome; do not expose an earlier
        // transient diagnostic as if it still described the running runtime.
        lastReason = "";
        return true;
    }

    /**
     * Native start failed or timed out. {@code nativeConfirmedStopped} must be true only
     * when the runtime has verifiably stopped; otherwise the runtime is UNCERTAIN.
     */
    public synchronized boolean startFailed(long attempt, boolean nativeConfirmedStopped, String reason) {
        if (state != State.STARTING || attempt != currentAttempt) {
            staleStartResults = incrementSaturated(staleStartResults);
            return false;
        }
        lastReason = reason == null ? "" : reason;
        state = nativeConfirmedStopped ? State.FAILED : State.UNCERTAIN;
        recordTransition();
        return true;
    }

    /** User or system requested stop. Supersedes any in-flight attempt. */
    public synchronized boolean requestStop() {
        // Idempotent: a repeated stop while already stopping is not a new transition.
        if (state == State.IDLE || state == State.STOPPED || state == State.FAILED
                || state == State.STOPPING || state == State.UNCERTAIN) {
            rejectedStopRequests = incrementSaturated(rejectedStopRequests);
            return false;
        }
        currentAttempt = 0L; // any late result from the superseded attempt is now stale
        state = State.STOPPING;
        recordTransition();
        return true;
    }

    /** Native stop verifiably returned. */
    public synchronized boolean stopConfirmed() {
        if (state != State.STOPPING) return false;
        state = State.STOPPED;
        recordTransition();
        lastReason = "";
        return true;
    }

    /** Native stop did not return in time; the runtime may still be using the TUN. */
    public synchronized boolean stopTimedOut(String reason) {
        if (state != State.STOPPING) return false;
        lastReason = reason == null ? "" : reason;
        state = State.UNCERTAIN;
        recordTransition();
        return true;
    }

    /**
     * Recovery from UNCERTAIN. Requires fresh native evidence: the caller passes what the
     * native runtime reports now. The state moves to STOPPED only when that evidence says
     * the runtime is not running. Without evidence the TUN must stay retained.
     */
    public synchronized boolean confirmNativeStopped(boolean nativeStillRunning) {
        if (state != State.UNCERTAIN) return false;
        if (nativeStillRunning) {
            nativeStillRunningConfirmations = incrementSaturated(nativeStillRunningConfirmations);
            lastReason = "native runtime still running; remains uncertain";
            return false;
        }
        state = State.STOPPED;
        recordTransition();
        lastReason = "";
        return true;
    }

    /** True only when no native runtime can still use the TUN descriptor. */
    public synchronized boolean canReleaseTun() {
        return state == State.IDLE || state == State.STOPPED || state == State.FAILED;
    }

    /** Coherent immutable lifecycle evidence for diagnostics and audit consumers. */
    public synchronized java.util.Map<String, Object> diagnosticsSnapshot() {
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("state", state.name());
        out.put("currentAttempt", currentAttempt);
        out.put("lastIssuedAttempt", lastIssuedAttempt);
        out.put("stateRevision", stateRevision);
        out.put("transitionCount", transitionCount);
        out.put("rejectedStartRequests", rejectedStartRequests);
        out.put("rejectedStopRequests", rejectedStopRequests);
        out.put("staleStartResults", staleStartResults);
        out.put("nativeStillRunningConfirmations", nativeStillRunningConfirmations);
        out.put("lastReason", lastReason);
        out.put("canReleaseTun", canReleaseTun());
        out.put("hasActiveAttempt", state == State.STARTING || state == State.RUNNING
                || state == State.STOPPING || state == State.UNCERTAIN);
        out.put("isTransitioning", state == State.STARTING || state == State.STOPPING);
        out.put("isTerminal", state == State.IDLE || state == State.STOPPED || state == State.FAILED);
        return java.util.Collections.unmodifiableMap(out);
    }
}
