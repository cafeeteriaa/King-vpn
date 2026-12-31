package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Pure lifecycle of one capability (scanner source, transport, engine feature).
 *
 * States: DISCOVERED, PENDING_VERIFICATION, VERIFIED, DEGRADED, TEMPORARILY_FAILED,
 * RECOVERY_PENDING, RECOVERED, REJECTED.
 *
 * Rules:
 *  - VERIFIED requires full evidence: runtime observed, real traffic observed, DNS leak
 *    check passed, IP leak check passed, a test id and an observation time. Any missing
 *    item is rejected (fail-closed). Evidence is never inferred from a state name.
 *  - Transient failures never move a capability to REJECTED. Only an explicit invalidity
 *    (for example a malformed or unsupported definition) can reject it.
 *  - Retry delays are bounded: exponential, capped at MAX_RETRY_DELAY_MS, never unbounded.
 *  - Illegal transitions return false and leave the state unchanged.
 */
public final class KingCapabilityState {
    public enum State {
        DISCOVERED, PENDING_VERIFICATION, VERIFIED, DEGRADED,
        TEMPORARILY_FAILED, RECOVERY_PENDING, RECOVERED, REJECTED
    }

    public static final long BASE_RETRY_DELAY_MS = 2_000L;
    public static final long MAX_RETRY_DELAY_MS = 300_000L;

    /** Allowed transitions. REJECTED is terminal inside this machine. */
    private static final Map<State, Set<State>> ALLOWED = new EnumMap<>(State.class);

    static {
        ALLOWED.put(State.DISCOVERED, EnumSet.of(State.PENDING_VERIFICATION, State.REJECTED));
        ALLOWED.put(State.PENDING_VERIFICATION, EnumSet.of(State.DISCOVERED, State.TEMPORARILY_FAILED, State.VERIFIED, State.REJECTED));
        ALLOWED.put(State.VERIFIED, EnumSet.of(State.DEGRADED, State.TEMPORARILY_FAILED));
        ALLOWED.put(State.DEGRADED, EnumSet.of(State.VERIFIED, State.TEMPORARILY_FAILED));
        ALLOWED.put(State.TEMPORARILY_FAILED, EnumSet.of(State.PENDING_VERIFICATION, State.RECOVERY_PENDING, State.REJECTED));
        ALLOWED.put(State.RECOVERY_PENDING, EnumSet.of(State.RECOVERED, State.TEMPORARILY_FAILED, State.REJECTED));
        ALLOWED.put(State.RECOVERED, EnumSet.of(State.VERIFIED, State.DEGRADED, State.TEMPORARILY_FAILED));
        ALLOWED.put(State.REJECTED, Collections.<State>emptySet());
    }

    /** Evidence required before a capability may be VERIFIED. */
    public static final class Evidence {
        public final boolean runtimeObserved;
        public final boolean trafficObserved;
        public final boolean dnsLeakCheckPassed;
        public final boolean ipLeakCheckPassed;
        public final String testId;
        public final long observedAtMs;

        public Evidence(boolean runtimeObserved, boolean trafficObserved, boolean dnsLeakCheckPassed,
                        boolean ipLeakCheckPassed, String testId, long observedAtMs) {
            this.runtimeObserved = runtimeObserved;
            this.trafficObserved = trafficObserved;
            this.dnsLeakCheckPassed = dnsLeakCheckPassed;
            this.ipLeakCheckPassed = ipLeakCheckPassed;
            this.testId = testId;
            this.observedAtMs = observedAtMs;
        }

        /** True only when every verification requirement is present. */
        public boolean isComplete() {
            return runtimeObserved && trafficObserved && dnsLeakCheckPassed && ipLeakCheckPassed
                    && testId != null && !testId.trim().isEmpty() && observedAtMs > 0L;
        }
    }

    private State state = State.DISCOVERED;
    private int transientFailures = 0;
    private String lastReason = "";

    public synchronized State state() { return state; }
    public synchronized int transientFailures() { return transientFailures; }
    public synchronized String lastReason() { return lastReason; }

    public static boolean isTransitionAllowed(State from, State to) {
        if (from == null || to == null) return false;
        return ALLOWED.get(from).contains(to);
    }

    /** Moves to {@code to} if the transition is allowed. */
    private boolean move(State to, String reason) {
        if (!isTransitionAllowed(state, to)) return false;
        state = to;
        lastReason = reason == null ? "" : reason;
        return true;
    }

    public synchronized boolean startVerification() {
        return move(State.PENDING_VERIFICATION, "verification started");
    }

    /** Restores the prior retryable state when a verification attempt is cancelled or cannot be funded. */
    public synchronized boolean cancelVerification(State previousState) {
        if (previousState != State.DISCOVERED && previousState != State.TEMPORARILY_FAILED) return false;
        return move(previousState, "verification cancelled; prior state restored");
    }

    /** VERIFIED is accepted only with complete evidence. Incomplete evidence is refused. */
    public synchronized boolean markVerified(Evidence evidence) {
        if (evidence == null || !evidence.isComplete()) {
            lastReason = "verification refused: incomplete evidence";
            return false;
        }
        if (state == State.DEGRADED || state == State.RECOVERED || state == State.PENDING_VERIFICATION) {
            transientFailures = 0;
            return move(State.VERIFIED, "verified with evidence test=" + evidence.testId);
        }
        return false;
    }

    /**
     * Rolls back a run-bound verification invalidation when that run is cancelled or
     * cannot obtain its evidence budget. This is deliberately limited to the two
     * previously selectable states and never creates VERIFIED/RECOVERED from another state.
     */
    public synchronized boolean restoreSelectableState(State previousState) {
        if (state != State.DEGRADED
                || (previousState != State.VERIFIED && previousState != State.RECOVERED)) return false;
        state = previousState;
        lastReason = "run-bound verification cancelled; prior selectable state restored";
        return true;
    }

    public synchronized boolean markDegraded(String reason) {
        return move(State.DEGRADED, reason);
    }

    /** Transient failure: counted, never rejects. */
    public synchronized boolean markTransientFailure(String reason) {
        if (!isTransitionAllowed(state, State.TEMPORARILY_FAILED)) return false;
        if (transientFailures < Integer.MAX_VALUE) transientFailures++;
        return move(State.TEMPORARILY_FAILED, reason);
    }

    /** Explicit invalidity: the only path that rejects a capability. */
    public synchronized boolean markInvalid(String reason) {
        return move(State.REJECTED, reason);
    }

    public synchronized boolean scheduleRecovery() {
        return move(State.RECOVERY_PENDING, "recovery scheduled");
    }

    public synchronized boolean recoveryRetryFailed(String reason) {
        return move(State.TEMPORARILY_FAILED, reason);
    }

    public synchronized boolean recoveredOk() {
        return move(State.RECOVERED, "recovered");
    }

    /**
     * Bounded exponential backoff for the next retry. Fail-closed for invalid input:
     * a negative failure count is treated as zero, and the result never exceeds the cap.
     */
    public static long retryDelayMs(int failures) {
        int f = Math.max(0, failures);
        if (f >= 16) return MAX_RETRY_DELAY_MS;
        long delay = BASE_RETRY_DELAY_MS << f;
        return Math.min(delay, MAX_RETRY_DELAY_MS);
    }
}
