package com.kingvpn.king_vpn;

import com.kingvpn.king_vpn.KingCapabilityState.Evidence;
import com.kingvpn.king_vpn.KingCapabilityState.State;

/** Behavioural checks for KingCapabilityState. Run by test/test_capability_state_contract.py. */
public final class KingCapabilityStateCheck {
    private static int checks = 0;

    private static void expect(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("check failed: " + what);
    }

    private static Evidence full() {
        return new Evidence(true, true, true, true, "test-42", 1_700_000_000_000L);
    }

    public static void main(String[] args) {
        // Happy path: discovered -> pending -> verified with full evidence.
        KingCapabilityState c = new KingCapabilityState();
        expect(c.state() == State.DISCOVERED, "starts DISCOVERED");
        expect(c.startVerification(), "start verification");
        expect(c.markVerified(full()), "verified with full evidence");
        expect(c.state() == State.VERIFIED, "state VERIFIED");

        // Evidence gate: each missing item refuses VERIFIED.
        Evidence[] incomplete = {
            new Evidence(false, true, true, true, "t", 1L),
            new Evidence(true, false, true, true, "t", 1L),
            new Evidence(true, true, false, true, "t", 1L),
            new Evidence(true, true, true, false, "t", 1L),
            new Evidence(true, true, true, true, "", 1L),
            new Evidence(true, true, true, true, null, 1L),
            new Evidence(true, true, true, true, "t", 0L),
        };
        for (Evidence e : incomplete) {
            KingCapabilityState s = new KingCapabilityState();
            s.startVerification();
            expect(!s.markVerified(e), "incomplete evidence refused");
            expect(s.state() == State.PENDING_VERIFICATION, "state unchanged after refusal");
        }
        KingCapabilityState nullEv = new KingCapabilityState();
        nullEv.startVerification();
        expect(!nullEv.markVerified(null), "null evidence refused");

        // Illegal transitions are refused and leave state unchanged.
        KingCapabilityState d = new KingCapabilityState();
        expect(!d.markVerified(full()), "cannot verify straight from DISCOVERED");
        expect(d.state() == State.DISCOVERED, "DISCOVERED unchanged");
        expect(!d.markDegraded("x"), "cannot degrade from DISCOVERED");
        expect(!d.recoveredOk(), "cannot recover from DISCOVERED");

        // Transient failure never rejects, and is counted.
        KingCapabilityState t = new KingCapabilityState();
        t.startVerification();
        expect(t.markTransientFailure("timeout"), "transient failure accepted");
        expect(t.state() == State.TEMPORARILY_FAILED, "TEMPORARILY_FAILED");
        expect(t.transientFailures() == 1, "transient failure counted");
        expect(t.state() != State.REJECTED, "transient failure does not reject");

        // Retryable verification can be cancelled without losing the previous state or failure history.
        KingCapabilityState retry = new KingCapabilityState();
        retry.startVerification();
        retry.markTransientFailure("temporary network failure");
        expect(retry.startVerification(), "TEMPORARILY_FAILED can re-enter verification");
        expect(retry.state() == State.PENDING_VERIFICATION, "retry enters PENDING_VERIFICATION");
        expect(retry.cancelVerification(State.TEMPORARILY_FAILED), "cancel restores prior retry state");
        expect(retry.state() == State.TEMPORARILY_FAILED, "cancel restores TEMPORARILY_FAILED");
        expect(retry.transientFailures() == 1, "cancel preserves transient failure history");
        expect(!retry.cancelVerification(State.DISCOVERED), "cancel cannot restore an unrelated prior state");

        KingCapabilityState firstAttempt = new KingCapabilityState();
        firstAttempt.startVerification();
        expect(firstAttempt.cancelVerification(State.DISCOVERED), "first attempt cancellation restores DISCOVERED");
        expect(firstAttempt.state() == State.DISCOVERED, "first attempt returns to DISCOVERED");

        // Recovery cycle: TEMPORARILY_FAILED -> RECOVERY_PENDING -> RECOVERED -> VERIFIED.
        expect(t.scheduleRecovery(), "schedule recovery");
        expect(t.recoveryRetryFailed("still down"), "retry failed returns to TEMPORARILY_FAILED");
        expect(t.state() == State.TEMPORARILY_FAILED, "back to TEMPORARILY_FAILED");
        expect(t.scheduleRecovery(), "schedule recovery again");
        expect(t.recoveredOk(), "recovered");
        expect(t.markVerified(full()), "re-verified after recovery with evidence");
        expect(t.state() == State.VERIFIED && t.transientFailures() == 0, "failure counter reset on verify");

        // Degradation and re-verification.
        expect(t.markDegraded("throughput dropped"), "degraded from VERIFIED");
        expect(t.markVerified(full()), "re-verified from DEGRADED with evidence");
        expect(!t.markVerified(new Evidence(false, true, true, true, "t", 1L)),
                "re-verification also needs evidence");

        // REJECTED is reached only by explicit invalidity, and is terminal.
        KingCapabilityState r = new KingCapabilityState();
        expect(r.markInvalid("malformed definition"), "explicit invalidity rejects");
        expect(r.state() == State.REJECTED, "REJECTED");
        expect(!r.startVerification(), "REJECTED is terminal");
        expect(!r.markVerified(full()), "REJECTED cannot be verified");
        expect(r.state() == State.REJECTED, "REJECTED remains");

        // Retry delay: bounded, monotonic, fail-closed for negative input.
        expect(KingCapabilityState.retryDelayMs(0) == 2_000L, "base delay");
        expect(KingCapabilityState.retryDelayMs(1) == 4_000L, "doubles");
        expect(KingCapabilityState.retryDelayMs(-5) == KingCapabilityState.retryDelayMs(0), "negative fails closed to base");
        expect(KingCapabilityState.retryDelayMs(1000) == KingCapabilityState.MAX_RETRY_DELAY_MS, "huge failure count capped");
        long prev = 0L;
        for (int f = 0; f < 40; f++) {
            long d1 = KingCapabilityState.retryDelayMs(f);
            expect(d1 >= prev && d1 <= KingCapabilityState.MAX_RETRY_DELAY_MS, "monotonic and capped at " + f);
            prev = d1;
        }

        // Transition table sanity.
        expect(KingCapabilityState.isTransitionAllowed(State.VERIFIED, State.DEGRADED), "table: VERIFIED->DEGRADED");
        expect(!KingCapabilityState.isTransitionAllowed(State.DISCOVERED, State.VERIFIED), "table: no direct verify");
        expect(!KingCapabilityState.isTransitionAllowed(null, State.VERIFIED), "null from fails closed");

        System.out.println("KingCapabilityStateCheck OK: " + checks + " checks");
    }
}
