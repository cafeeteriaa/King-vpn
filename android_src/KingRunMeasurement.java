package com.kingvpn.king_vpn;

import java.net.URL;

/**
 * Integration API for one run-bound measurement. It joins four steps that must stay together:
 * the ledger confirms the run is still current, KingLiveMeasurement performs the transfer with the run's own
 * budget, KingRunEvidence classifies the result, and the ledger records it.
 *
 * A result is usable only when the ledger recorded it AND the verdict is ACCEPTED. Callers never get a usable
 * result from a refused run, a cancelled run, or a late callback.
 */
public final class KingRunMeasurement {

    public static final class Outcome {
        public final KingRunLedger.Accept accept;
        public final KingRunEvidence.Verdict verdict;
        /** Null when the transfer was not attempted (the run was not current). */
        public final KingLiveMeasurement.Status status;
        public final KingTransportMeasurement measurement;

        Outcome(KingRunLedger.Accept accept, KingRunEvidence.Verdict verdict,
                KingLiveMeasurement.Status status, KingTransportMeasurement measurement) {
            this.accept = accept;
            this.verdict = verdict;
            this.status = status;
            this.measurement = measurement;
        }

        /** True only when the result is recorded for the current run and proves throughput through the core. */
        public boolean usable() {
            return accept == KingRunLedger.Accept.RECORDED && verdict == KingRunEvidence.Verdict.ACCEPTED;
        }
    }

    private KingRunMeasurement() {
        throw new AssertionError("no instances");
    }

    public static Outcome measure(KingRunLedger ledger, KingRunLedger.Token token, URL url,
                                  KingLiveMeasurement.Route route, int connectTimeoutMs, int readTimeoutMs,
                                  long maxBytes, KingLiveMeasurement.Cancellation cancel,
                                  KingStageBudget budget, long nowMs) {
        if (ledger == null || token == null) {
            throw new IllegalArgumentException("ledger and token are required");
        }
        if (!ledger.isCurrent(token, nowMs)) {
            // Refused before any network activity: a superseded or cancelled run must not touch the network.
            KingRunLedger.Accept refused = ledger.complete(token, "not-current", nowMs);
            return new Outcome(refused, KingRunEvidence.Verdict.MISSING, null, null);
        }
        KingLiveMeasurement.Result r = KingLiveMeasurement.run(
                token.resourceId, token.runId, token.configKey, token.coreId, url, route,
                nowMs, connectTimeoutMs, readTimeoutMs, maxBytes, token.budgetMs, cancel, budget);
        KingTransportMeasurement m = r.measurement;
        if (r.status == KingLiveMeasurement.Status.CANCELLED) {
            ledger.cancel(token);
            return new Outcome(KingRunLedger.Accept.REFUSED_CANCELLED, KingRunEvidence.Verdict.MISSING,
                    r.status, null);
        }
        // Use the measured end timestamp, not the caller's start timestamp. Otherwise a transfer that
        // finishes after the run budget could be committed using a stale pre-deadline clock value.
        long completedAtMs = r.endedAtMs;
        KingRunEvidence.Verdict verdict = KingRunEvidence.classify(m, token, completedAtMs);
        KingRunLedger.Accept accept = ledger.complete(token, r.status.name() + ":" + verdict.name(), completedAtMs);
        return new Outcome(accept, verdict, r.status, m);
    }
}
