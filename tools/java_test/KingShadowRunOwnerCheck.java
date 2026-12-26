package com.kingvpn.king_vpn;

/** Lifecycle regression checks for the service's single shadow-run owner. */
public final class KingShadowRunOwnerCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        KingRunLedger ledger = new KingRunLedger();
        KingShadowRunOwner owner = new KingShadowRunOwner(ledger);

        KingRunLedger.Token first = owner.begin("res-a", "cfg-a", "xray", 10_000L, 100L);
        check(owner.currentToken() == first, "first token is owned");
        check(ledger.stateOf(first) == KingRunLedger.State.ACTIVE, "first token starts active");

        boolean invalidReplacementRefused = false;
        try { owner.begin("res-invalid", "", "xray", 10_000L, 150L); }
        catch (IllegalArgumentException expected) { invalidReplacementRefused = true; }
        check(invalidReplacementRefused, "invalid replacement is rejected");
        check(owner.currentToken() == first && ledger.stateOf(first) == KingRunLedger.State.ACTIVE,
                "invalid replacement cannot cancel or detach the current active run");

        KingRunLedger.Token second = owner.begin("res-b", "cfg-b", "xray", 10_000L, 200L);
        check(ledger.stateOf(first) == KingRunLedger.State.CANCELLED,
                "replacing a run with a different resource cancels the old run");
        check(owner.currentToken() == second && owner.currentState() == KingRunLedger.State.ACTIVE,
                "new token is the only owned active run");

        check(owner.complete("startup-probe-ok", 300L) == KingRunLedger.Accept.RECORDED,
                "startup result is recorded for the current run");
        check(owner.currentToken() == null, "completion detaches the token");
        check(ledger.stateOf(second) == KingRunLedger.State.COMPLETED,
                "completed token is terminal");

        KingRunLedger.Token failedStart = owner.begin("res-c", "cfg-c", "xray", 10_000L, 400L);
        check(owner.complete("core-start-failed", 450L) == KingRunLedger.Accept.RECORDED,
                "native start failure is a terminal recorded outcome");
        check(owner.currentToken() == null &&
                ledger.stateOf(failedStart) == KingRunLedger.State.COMPLETED,
                "failed native start does not leave an active token");

        KingRunLedger.Token cancelled = owner.begin("res-d", "cfg-d", "xray", 10_000L, 500L);
        check(owner.cancelCurrent(), "current run can be cancelled");
        check(!owner.cancelCurrent(), "cancellation is idempotent");
        check(owner.currentToken() == null &&
                ledger.stateOf(cancelled) == KingRunLedger.State.CANCELLED,
                "cancelled run is detached and terminal");

        KingRunLedger.Token activeOne = owner.begin("res-e", "cfg-e", "xray", 10_000L, 600L);
        KingRunLedger.Token activeTwo = owner.begin("res-f", "cfg-f", "xray", 10_000L, 700L);
        check(ledger.stateOf(activeOne) == KingRunLedger.State.CANCELLED,
                "begin cancels a previous active token across resources");
        check(owner.cancelAll() == 1, "cancelAll cancels the one active owner token");
        check(ledger.stateOf(activeTwo) == KingRunLedger.State.CANCELLED &&
                owner.currentToken() == null, "cancelAll leaves no owned active token");

        KingRunLedger.Token expired = owner.begin("res-g", "cfg-g", "xray", 10L, 800L);
        check(owner.complete("late", 811L) == KingRunLedger.Accept.REFUSED_EXPIRED,
                "late completion is refused by the ledger");
        check(owner.currentToken() == null &&
                ledger.stateOf(expired) == KingRunLedger.State.EXPIRED,
                "expired completion still detaches the owner token");

        for (int i = 0; i < 600; i++) {
            KingRunLedger.Token token = owner.begin("res-" + i, "cfg-" + i, "xray", 100L, 1000L + i);
            owner.complete("done", 1001L + i);
        }
        check(owner.currentToken() == null, "repeated success leaves no current token");
        check(owner.ledgerSize() <= 256, "terminal history remains bounded");

        System.out.println("OK KingShadowRunOwnerCheck " + checks + " checks");
    }
}
