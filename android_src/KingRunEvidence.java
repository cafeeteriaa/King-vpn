package com.kingvpn.king_vpn;

/**
 * Decides whether one measurement is usable evidence for one run. The rules are strict on purpose:
 * the run must match, the binding must match, the evidence must be fresh, the run must have gone through the live
 * core, and it must carry throughput. A ping or a socket probe alone is never accepted.
 *
 * Leak checks are not part of this verdict. They are reported separately by the leak layer.
 */
public final class KingRunEvidence {

    public enum Verdict {
        ACCEPTED,
        MISSING,
        WRONG_RUN,
        WRONG_BINDING,
        FUTURE,
        EXPIRED,
        FAILED,
        NOT_RUNTIME_OBSERVED,
        NO_THROUGHPUT
    }

    private KingRunEvidence() {
        throw new AssertionError("no instances");
    }

    public static Verdict classify(KingTransportMeasurement m, KingRunLedger.Token token, long nowMs) {
        if (m == null || token == null) return Verdict.MISSING;
        if (m.runId == null || !m.runId.equals(token.runId)) return Verdict.WRONG_RUN;
        if (!KingEvidenceRepository.keyOf(token.configKey, token.coreId)
                .equals(KingEvidenceRepository.keyOf(m.configKey, m.coreId))) {
            return Verdict.WRONG_BINDING;
        }
        long age = nowMs - m.observedAtMs;
        if (age < 0L) return Verdict.FUTURE;
        if (age > KingEvidencePolicy.TTL_MS) return Verdict.EXPIRED;
        if (m.failure != KingTransportMeasurement.Failure.NONE) return Verdict.FAILED;
        if (!m.runtimeObserved) return Verdict.NOT_RUNTIME_OBSERVED;
        if (m.transferBytes <= 0L) return Verdict.NO_THROUGHPUT;
        return Verdict.ACCEPTED;
    }
}
