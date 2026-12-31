package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Small facade for recording Xray attempt outcomes and obtaining advisory health
 * scores from the same bounded telemetry source.
 *
 * The facade is intentionally opt-in. It has no transport side effects and does
 * not alter the current candidate ordering unless a caller explicitly consumes
 * the returned score.
 */
public final class KingXrayTelemetry {
    private final KingXrayAttemptLedger ledger;

    public KingXrayTelemetry() {
        this(new KingXrayAttemptLedger());
    }

    public KingXrayTelemetry(KingXrayAttemptLedger ledger) {
        if (ledger == null) throw new IllegalArgumentException("ledger is required");
        this.ledger = ledger;
    }

    public KingXrayAttemptLedger.Snapshot record(String candidateId,
            KingXrayAttemptLedger.Outcome outcome, long timestampMs,
            long durationMs, String reason) {
        return ledger.record(candidateId, outcome, timestampMs, durationMs, reason);
    }

    public int score(String candidateId, long nowMs) {
        return KingXrayAttemptScorer.score(ledger.snapshot(candidateId), nowMs);
    }

    public String healthBand(String candidateId, long nowMs) {
        return KingXrayAttemptScorer.band(score(candidateId, nowMs));
    }

    public Map<String, Object> candidateDiagnostics(String candidateId, long nowMs) {
        KingXrayAttemptLedger.Snapshot snapshot = ledger.snapshot(candidateId);
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("known", snapshot != null);
        out.put("score", KingXrayAttemptScorer.score(snapshot, nowMs));
        out.put("healthBand", KingXrayAttemptScorer.band(
                KingXrayAttemptScorer.score(snapshot, nowMs)));
        if (snapshot != null) {
            out.put("attempts", snapshot.attempts);
            out.put("successes", snapshot.successes);
            out.put("failures", snapshot.failures);
            out.put("timeouts", snapshot.timeouts);
            out.put("cancellations", snapshot.cancellations);
            out.put("recoveryRequired", snapshot.recoveryRequired);
            out.put("consecutiveFailures", snapshot.consecutiveFailures);
            out.put("lastAttemptMs", snapshot.lastAttemptMs);
            out.put("lastSuccessMs", snapshot.lastSuccessMs);
            out.put("averageSuccessDurationMs", snapshot.averageSuccessDurationMs);
        }
        return Collections.unmodifiableMap(out);
    }

    public Map<String, Long> diagnostics() {
        return ledger.diagnostics();
    }

    public void clear() {
        ledger.clear();
    }
}
