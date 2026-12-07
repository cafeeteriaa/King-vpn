package com.kingvpn.king_vpn;

/** Session 31: every verdict of the run-bound evidence rules, including "ping alone is never accepted". */
public final class KingRunEvidenceCheck {
    private static int checks = 0;
    private static final long NOW = 10_000_000L;
    private static final String CFG = "cfg-ev";

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    static KingTransportMeasurement m(String runId, String cfg, String core, long observedAt,
                                      KingTransportMeasurement.Failure f, long bytes, boolean runtime) {
        return new KingTransportMeasurement(cfg, core, runId, observedAt, f, bytes > 0 ? 12.0 : Double.NaN,
                bytes, bytes > 0 ? 1_000_000L : 0L, 1, 0, true, true, true, runtime, null, null);
    }

    public static void main(String[] args) {
        KingRunLedger ledger = new KingRunLedger();
        KingRunLedger.Token t = ledger.begin("res-ev", CFG, "xray", 60_000L, NOW);
        String rid = t.runId;

        check(KingRunEvidence.classify(null, t, NOW) == KingRunEvidence.Verdict.MISSING, "no measurement is MISSING");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW, KingTransportMeasurement.Failure.NONE, 4096, true), null, NOW)
                == KingRunEvidence.Verdict.MISSING, "no token is MISSING");

        check(KingRunEvidence.classify(m("res-ev/other", CFG, "xray", NOW, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.WRONG_RUN, "evidence from another run is WRONG_RUN");
        check(KingRunEvidence.classify(m(rid, "cfg-other", "xray", NOW, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.WRONG_BINDING, "evidence for another config is WRONG_BINDING");
        check(KingRunEvidence.classify(m(rid, CFG, "wireguard", NOW, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.WRONG_BINDING, "evidence for another core is WRONG_BINDING");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW + 1L, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.FUTURE, "evidence from the future is FUTURE");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW - KingEvidencePolicy.TTL_MS - 1L, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.EXPIRED, "evidence older than the TTL is EXPIRED");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW, KingTransportMeasurement.Failure.TIMEOUT, 0, true), t, NOW)
                == KingRunEvidence.Verdict.FAILED, "a failed measurement is FAILED");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW, KingTransportMeasurement.Failure.NONE, 4096, false), t, NOW)
                == KingRunEvidence.Verdict.NOT_RUNTIME_OBSERVED, "a measurement without the live core is NOT_RUNTIME_OBSERVED");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW, KingTransportMeasurement.Failure.NONE, 0, true), t, NOW)
                == KingRunEvidence.Verdict.NO_THROUGHPUT, "a ping-only result with no transfer is NO_THROUGHPUT");
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.ACCEPTED, "a complete run-bound measurement is ACCEPTED");

        // The boundary: exactly the TTL is still fresh.
        check(KingRunEvidence.classify(m(rid, CFG, "xray", NOW - KingEvidencePolicy.TTL_MS, KingTransportMeasurement.Failure.NONE, 4096, true), t, NOW)
                == KingRunEvidence.Verdict.ACCEPTED, "evidence exactly at the TTL is still ACCEPTED");

        System.out.println("OK KingRunEvidenceCheck " + checks + " checks");
    }
}
