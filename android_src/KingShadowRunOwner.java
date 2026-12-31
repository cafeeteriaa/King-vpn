package com.kingvpn.king_vpn;

/**
 * Single-owner lifecycle for the service's shadow connection run.
 *
 * KingRunLedger supports concurrent resources, but KingVpnService has only one
 * in-flight core start at a time. This wrapper guarantees that replacing a
 * pending attempt cancels its old token, and every completion/cancel path
 * detaches the token before returning. It never makes connection decisions.
 */
public final class KingShadowRunOwner {
    private final KingRunLedger ledger;
    private KingRunLedger.Token current;

    public KingShadowRunOwner() {
        this(new KingRunLedger());
    }

    KingShadowRunOwner(KingRunLedger ledger) {
        if (ledger == null) throw new IllegalArgumentException("ledger is required");
        this.ledger = ledger;
    }

    public synchronized KingRunLedger.Token begin(
            String resourceId, String configKey, String coreId, long budgetMs, long nowMs) {
        // Validate and create the replacement before touching the current run. An invalid
        // request must not cancel a healthy in-flight attempt.
        KingRunLedger.Token previous = current;
        KingRunLedger.Token next = ledger.begin(resourceId, configKey, coreId, budgetMs, nowMs);
        current = next;
        if (previous != null) ledger.cancel(previous);
        return next;
    }

    public synchronized KingRunLedger.Accept complete(String outcome, long nowMs) {
        KingRunLedger.Token token = current;
        current = null;
        if (token == null) return KingRunLedger.Accept.REFUSED_UNKNOWN;
        return ledger.complete(token, outcome, nowMs);
    }

    public synchronized boolean cancelCurrent() {
        return cancelCurrentLocked();
    }

    public synchronized int cancelAll() {
        current = null;
        return ledger.cancelAll();
    }

    public synchronized KingRunLedger.Token currentToken() {
        return current;
    }

    public synchronized KingRunLedger.State currentState() {
        return ledger.stateOf(current);
    }

    public synchronized int ledgerSize() {
        return ledger.size();
    }

    private boolean cancelCurrentLocked() {
        KingRunLedger.Token token = current;
        current = null;
        return token != null && ledger.cancel(token);
    }
}
