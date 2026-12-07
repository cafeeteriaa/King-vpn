package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/**
 * Run-bound EVIDENCE: a verdict for run X may only be decided by measurements carrying run X, for the
 * expected (config, core) pair. Previous-run, foreign-core and foreign-config evidence must never reach VERIFIED.
 * Pure Java; no Android code is touched.
 */
public final class KingRunBindingCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String CFG = "cfg-A";
    private static final String CORE = "xray";

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static KingTransportMeasurement m(String cfg, String core, String run, boolean leaksOk, long at) {
        Boolean leak = leaksOk;
        return new KingTransportMeasurement(cfg, core, run, at,
                KingTransportMeasurement.Failure.NONE, 40.0,
                5_000_000L, 1_000_000_000L,
                10, 0, true, false, true, true, leak, leak);
    }

    private static KingTransportMeasurement failing(String cfg, String core, String run, long at) {
        return new KingTransportMeasurement(cfg, core, run, at,
                KingTransportMeasurement.Failure.TIMEOUT, 0.0,
                0L, 0L, 10, 10, true, false, true, true, true, true);
    }

    public static void main(String[] args) {
        // Positive: the bound run verifies, and the evidence names that run.
        List<KingTransportMeasurement> r1 = new ArrayList<>();
        r1.add(m(CFG, CORE, "R1", true, NOW - 1_000));
        KingEvidenceEvaluator.Result ok = KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", r1);
        check(ok.state == KingCapabilityState.State.VERIFIED, "bound passing run verifies");
        check(ok.evidence != null && "R1".equals(ok.evidence.testId), "evidence is tied to R1");

        // Replay / previous run: only R0 passed. Asking for R1 must not verify on R0's evidence.
        List<KingTransportMeasurement> onlyPrev = new ArrayList<>();
        onlyPrev.add(m(CFG, CORE, "R0", true, NOW - 2_000));
        KingEvidenceEvaluator.Result prev = KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", onlyPrev);
        check(prev.state != KingCapabilityState.State.VERIFIED, "previous-run evidence cannot verify R1");
        check(prev.evidence == null, "no evidence object for unbound window");

        // Mixed: R0 passes, R1 fails a leak check. R1 must not inherit R0's pass.
        List<KingTransportMeasurement> mixed = new ArrayList<>();
        mixed.add(m(CFG, CORE, "R0", true, NOW - 3_000));
        mixed.add(m(CFG, CORE, "R1", false, NOW - 1_000));
        KingEvidenceEvaluator.Result mix = KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", mixed);
        check(mix.state != KingCapabilityState.State.VERIFIED, "R1 leak failure is not rescued by R0");
        check(mix.reason.contains("ignored 1 unbound"), "foreign run is reported as ignored");

        // Foreign core and foreign config passing runs for the same run id are ignored.
        List<KingTransportMeasurement> foreign = new ArrayList<>();
        foreign.add(m(CFG, "sing-box", "R1", true, NOW - 1_000));
        foreign.add(m("cfg-B", CORE, "R1", true, NOW - 1_000));
        KingEvidenceEvaluator.Result fr = KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", foreign);
        check(fr.state != KingCapabilityState.State.VERIFIED, "foreign core/config cannot verify");

        // Bound run that failed transiently stays unverified and keeps its failure reason.
        List<KingTransportMeasurement> tf = new ArrayList<>();
        tf.add(failing(CFG, CORE, "R1", NOW - 1_000));
        KingEvidenceEvaluator.Result t = KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", tf);
        check(t.state != KingCapabilityState.State.VERIFIED, "failed bound run is not verified");
        check(t.reason.contains("transient failure"), "failure reason is preserved");

        // Empty window and wrong run id give DISCOVERED.
        KingEvidenceEvaluator.Result empty =
                KingEvidenceEvaluator.evaluateBound(CFG, CORE, "R1", new ArrayList<KingTransportMeasurement>());
        check(empty.state == KingCapabilityState.State.DISCOVERED, "empty window is DISCOVERED");

        // Input validation.
        boolean threwNull = false;
        try {
            KingEvidenceEvaluator.evaluateBound(CFG, CORE, null, r1);
        } catch (IllegalArgumentException e) {
            threwNull = true;
        }
        check(threwNull, "null runId is rejected");

        boolean threwEmpty = false;
        try {
            KingEvidenceEvaluator.evaluateBound(CFG, CORE, "", r1);
        } catch (IllegalArgumentException e) {
            threwEmpty = true;
        }
        check(threwEmpty, "empty runId is rejected");

        // Legacy evaluate() behaviour is unchanged for a single passing window.
        KingEvidenceEvaluator.Result legacy = KingEvidenceEvaluator.evaluate(CFG, CORE, r1);
        check(legacy.state == KingCapabilityState.State.VERIFIED, "legacy evaluate unchanged");

        System.out.println("OK KingRunBindingCheck " + checks + " checks");
    }
}
