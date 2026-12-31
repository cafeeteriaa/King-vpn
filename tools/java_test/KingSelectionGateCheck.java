package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/** Flagged selection gate: flag off is the legacy path, flag on is safe, every failure falls back to legacy. */
public final class KingSelectionGateCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final KingCapabilityState.Evidence FULL =
            new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static String uri(String host) {
        return "vless://" + UUID + "@" + host + ".example:443?security=tls#n";
    }

    private static KingFailoverPlanner.Candidate legacy(String name) {
        return KingFailoverPlanner.Candidate.create("legacy-" + name, name, name + ".legacy", "443", "xray");
    }

    private static KingTransportMeasurement transportFailure(String config, long at, String run) {
        return new KingTransportMeasurement(config, "xray", run, at,
                KingTransportMeasurement.Failure.TRANSPORT, Double.NaN, 0L, 0L, 1, 1,
                true, false, true, true, null, null);
    }

    public static void main(String[] args) {
        KingResourceRegistry r = new KingResourceRegistry();
        String v1 = r.add(uri("v1"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        String v2 = r.add(uri("v2"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(v1, FULL, NOW) && r.markVerified(v2, FULL, NOW), "two verified resources");
        // Present in the registry but not selectable: must never appear on the pipeline path.
        r.add(uri("discovered"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW);

        KingEvidenceRepository ev = new KingEvidenceRepository();
        KingSelectionPipeline p = new KingSelectionPipeline(r, ev);
        List<KingFailoverPlanner.Candidate> legacyOrder = new ArrayList<>();
        legacyOrder.add(legacy("a"));
        legacyOrder.add(legacy("b"));

        // 1. Flag off: legacy object returned, the pipeline is never consulted.
        int[] consulted = new int[1];
        KingSelectionPipeline.Cancellation probeHook = () -> { consulted[0]++; return false; };
        KingSelectionGate off = new KingSelectionGate(p, ev, KingSelectionGate.DEFAULT_ENABLED);
        check(!KingSelectionGate.DEFAULT_ENABLED && !off.isEnabled(), "flag defaults to off");
        KingSelectionGate.Decision d0 = off.choose("xray", 500, NOW, probeHook, legacyOrder);
        check(d0.source == KingSelectionGate.Source.LEGACY_FLAG_OFF && d0.order == legacyOrder,
                "flag off returns the legacy order itself");
        check(consulted[0] == 0, "flag off never runs the pipeline");

        // Fresh passing measurements for v1 and v2: under the session 25 rule a VERIFIED resource needs them.
        for (int i = 0; i < 3; i++) {
            ev.record(new KingTransportMeasurement(uri("v1"), "xray", "run-v1-good-" + i, NOW - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
            ev.record(new KingTransportMeasurement(uri("v2"), "xray", "run-v2-good-" + i, NOW - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        }
        // 2. Flag on: only eligible candidates, from the pipeline, in its ranked order.
        KingSelectionGate on = new KingSelectionGate(p, ev, true);
        KingSelectionGate.Decision d1 = on.choose("xray", 500, NOW, null, legacyOrder);
        check(d1.source == KingSelectionGate.Source.PIPELINE, "flag on uses the pipeline");
        final int[] gateLatePolls = {0};
        KingSelectionGate.Decision lateCancelled = on.choose("xray", 499, NOW + 1,
                () -> ++gateLatePolls[0] >= 9, legacyOrder);
        check(lateCancelled.source == KingSelectionGate.Source.LEGACY_FALLBACK
                        && "CANCELLED".equals(lateCancelled.reason) && lateCancelled.order == legacyOrder,
                "cancellation during post-pipeline evidence filtering returns the untouched legacy order");
        check(d1.order.size() == 2, "only the two verified resources are offered");
        check(contains(d1.order, uri("v1")) && contains(d1.order, uri("v2")), "eligible candidates are offered");
        check(!contains(d1.order, uri("discovered")), "unverified resource is never offered");

        // 3. Cancellation: legacy order, no exception.
        KingSelectionGate.Decision d2 = on.choose("xray", 401, NOW + 1, () -> true, legacyOrder);
        check(d2.source == KingSelectionGate.Source.LEGACY_FALLBACK && d2.reason.equals("CANCELLED")
                && d2.order == legacyOrder, "cancellation falls back to legacy");

        // 4. Pipeline failure (a throwing hook stands in for a registry or storage fault): legacy, no exception.
        KingSelectionGate.Decision d3 = on.choose("xray", 402, NOW + 2,
                () -> { throw new IllegalStateException("injected fault"); }, legacyOrder);
        check(d3.source == KingSelectionGate.Source.LEGACY_FALLBACK && d3.reason.equals("PIPELINE_ERROR")
                && d3.order == legacyOrder, "pipeline exception falls back to legacy");

        // 5. Snapshot change during the scan: fail closed to legacy, nothing mixed is returned.
        boolean[] mutated = new boolean[1];
        KingSelectionGate.Decision d4 = on.choose("xray", 403, NOW + 3, () -> {
            if (!mutated[0]) {
                mutated[0] = true;
                r.add(uri("late"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW + 3);
            }
            return false;
        }, legacyOrder);
        check(d4.source == KingSelectionGate.Source.LEGACY_FALLBACK && d4.reason.equals("SNAPSHOT_CHANGED")
                && d4.order == legacyOrder, "snapshot change falls back to legacy");

        // 6. Empty pipeline result: legacy.
        KingResourceRegistry empty = new KingResourceRegistry();
        KingSelectionGate emptyGate = new KingSelectionGate(
                new KingSelectionPipeline(empty, new KingEvidenceRepository()), new KingEvidenceRepository(), true);
        KingSelectionGate.Decision d5 = emptyGate.choose("xray", 500, NOW, null, legacyOrder);
        check(d5.source == KingSelectionGate.Source.LEGACY_FALLBACK && d5.reason.equals("EMPTY")
                && d5.order == legacyOrder, "empty pipeline falls back to legacy");

        // v2 has fresh passing measurements, so it stays selectable under the no-unmeasured-verified rule.
        for (int i = 0; i < 3; i++) {
            ev.record(new KingTransportMeasurement(uri("v2"), "xray", "run-v2-" + i, NOW + 1 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        }
        // 7. Evidence filter: repeated measured transport failures for v1 take it off the pipeline path.
        for (int i = 0; i < 3; i++) {
            ev.record(transportFailure(uri("v1"), NOW + i, "run-" + i));
        }
        KingSelectionGate.Decision d6 = on.choose("xray", 404, NOW + 10, null, legacyOrder);
        check(d6.source == KingSelectionGate.Source.PIPELINE, "still on the pipeline path after evidence");
        check(d6.removedByEvidence == 1, "three measured transport failures remove v1 from the pipeline path");
        check(!contains(d6.order, uri("v1")) && contains(d6.order, uri("v2")),
                "v1 is removed and v2, unmeasured but verified, remains");
        check(d6.removedByEvidence + d6.order.size() == 2, "every candidate is either offered or counted as removed");

        // 8. Rollback is immediate.
        on.setEnabled(false);
        KingSelectionGate.Decision d7 = on.choose("xray", 405, NOW + 11, null, legacyOrder);
        check(d7.source == KingSelectionGate.Source.LEGACY_FLAG_OFF && d7.order == legacyOrder,
                "disabling the flag returns to legacy on the next call");

        // 9. Null legacy order is a programming error, not a silent empty order.
        boolean rejectedNull = false;
        try {
            on.choose("xray", 500, NOW, null, null);
        } catch (IllegalArgumentException e) {
            rejectedNull = true;
        }
        check(rejectedNull, "null legacy order is refused");

        // 10. A measured candidate that is only PENDING_VERIFICATION is not offered, even though its resource is verified.
        KingResourceRegistry r2 = new KingResourceRegistry();
        String w1 = r2.add(uri("w1"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r2.markVerified(w1, FULL, NOW), "pending-evidence fixture verified");
        KingEvidenceRepository ev2 = new KingEvidenceRepository();
        ev2.record(new KingTransportMeasurement(uri("w1"), "xray", "run-w1", NOW,
                KingTransportMeasurement.Failure.NONE, 40.0, 1000L, 1_000_000L, 1, 0,
                true, false, true, true, false, true));
        KingSelectionGate g2 = new KingSelectionGate(new KingSelectionPipeline(r2, ev2), ev2, true);
        KingSelectionGate.Decision d8 = g2.choose("xray", 406, NOW + 20, null, legacyOrder);
        System.out.println("pending probe: source=" + d8.source + " reason=" + d8.reason
                + " offered=" + d8.order.size() + " removed=" + d8.removedByEvidence);
        check(d8.source == KingSelectionGate.Source.LEGACY_FALLBACK && d8.reason.equals("NO_ELIGIBLE"),
                "a measured candidate that is not verified is not offered; the gate falls back");

        // 11. Session 25 rule: a VERIFIED resource with no fresh measurement is removed, not kept as unmeasured.
        KingResourceRegistry r3 = new KingResourceRegistry();
        String u1 = r3.add(uri("u1"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r3.markVerified(u1, FULL, NOW), "unmeasured fixture verified");
        KingEvidenceRepository ev3 = new KingEvidenceRepository();
        KingSelectionGate g3 = new KingSelectionGate(new KingSelectionPipeline(r3, ev3), ev3, true);
        KingSelectionGate.Decision d9 = g3.choose("xray", 407, NOW + 20, null, legacyOrder);
        check(d9.source == KingSelectionGate.Source.LEGACY_FALLBACK && d9.order == legacyOrder,
                "verified but unmeasured is not offered; the gate falls back");
        Map<String, Object> gateStats = on.diagnosticsSnapshot();
        check(((Long) gateStats.get("totalDecisions")) == 7L,
                "gate telemetry counts every returned decision, including rollback and fallback");
        check(((Long) gateStats.get("pipelineDecisions")) >= 2L
                        && ((Long) gateStats.get("legacyFlagOffDecisions")) >= 1L
                        && ((Long) gateStats.get("fallbackDecisions")) >= 1L,
                "gate telemetry separates pipeline, flag-off, and legacy-fallback decisions");
        check(((Map<?, ?>) gateStats.get("fallbackReasons")).containsKey("CANCELLED"),
                "gate telemetry retains the fallback reason without changing the legacy order");
        boolean immutableGateStats = false;
        try {
            ((Map<?, ?>) gateStats).clear();
        } catch (UnsupportedOperationException expected) {
            immutableGateStats = true;
        }
        check(immutableGateStats, "gate diagnostics snapshot is immutable");

        // 12. Repository run-scoped snapshots isolate the requested run and retain stored history.
        List<KingTransportMeasurement> scoped =
                ev.windowForRun(uri("v1"), "xray", "current-run", NOW + 20);
        check(scoped.size() == 3, "run-scoped repository snapshot returns only current-run measurements");
        for (KingTransportMeasurement measurement : scoped) {
            check("current-run".equals(measurement.runId),
                    "run-scoped repository snapshot never exposes another run");
        }
        java.util.Map<String, List<KingTransportMeasurement>> atomicSnapshot =
                ev.snapshotForRun(java.util.Arrays.asList(
                        legacy("snapshot-v1"),
                        KingFailoverPlanner.Candidate.create("v1", "v1", uri("v1"), "443", "xray"),
                        KingFailoverPlanner.Candidate.create("v2", "v2", uri("v2"), "443", "xray")),
                        "current-run", NOW + 20);
        check(atomicSnapshot.size() == 3, "atomic evidence snapshot includes each distinct candidate key");
        check(atomicSnapshot.get(KingEvidenceRepository.keyOf(uri("v1"), "xray")).size() == 3
                        && atomicSnapshot.get(KingEvidenceRepository.keyOf(uri("v2"), "xray")).size() == 3,
                "atomic evidence snapshot groups measurements by config and core");
        boolean immutableAtomicSnapshot = false;
        try {
            atomicSnapshot.clear();
        } catch (UnsupportedOperationException expected) {
            immutableAtomicSnapshot = true;
        }
        check(immutableAtomicSnapshot, "atomic evidence snapshot map is immutable");
        boolean immutableAtomicValues = false;
        try {
            atomicSnapshot.get(KingEvidenceRepository.keyOf(uri("v1"), "xray")).clear();
        } catch (UnsupportedOperationException expected) {
            immutableAtomicValues = true;
        }
        check(immutableAtomicValues, "atomic evidence snapshot values are immutable");
        java.util.Map<String, List<KingTransportMeasurement>> deduplicatedSnapshot =
                ev.snapshotForRun(java.util.Arrays.asList(
                        KingFailoverPlanner.Candidate.create("v1", "v1", uri("v1"), "443", "xray"),
                        KingFailoverPlanner.Candidate.create("v1-copy", "v1-copy", uri("v1"), "8443", "xray")),
                        "current-run", NOW + 20);
        check(deduplicatedSnapshot.size() == 1,
                "atomic evidence snapshot deduplicates identical config/core keys");
        boolean rejectedNullCandidate = false;
        try {
            ev.snapshotForRun(java.util.Arrays.asList((KingFailoverPlanner.Candidate) null),
                    "current-run", NOW + 20);
        } catch (IllegalArgumentException expected) {
            rejectedNullCandidate = true;
        }
        check(rejectedNullCandidate, "atomic evidence snapshot rejects null candidates");
        boolean rejectedBlankCandidateKey = false;
        try {
            ev.snapshotForRun(java.util.Arrays.asList(
                    KingFailoverPlanner.Candidate.create("blank", "blank", "   ", "443", "xray")),
                    "current-run", NOW + 20);
        } catch (IllegalArgumentException expected) {
            rejectedBlankCandidateKey = true;
        }
        check(rejectedBlankCandidateKey, "atomic evidence snapshot rejects blank candidate config keys");
        boolean rejectedBlankMeasurementConfig = false;
        try {
            new KingTransportMeasurement("   ", "xray", "blank-config-run", NOW + 30,
                    KingTransportMeasurement.Failure.NONE, 1.0, 0L, 0L, 1, 0,
                    true, true, true, true, Boolean.TRUE, Boolean.TRUE);
        } catch (IllegalArgumentException expected) {
            rejectedBlankMeasurementConfig = true;
        }
        check(rejectedBlankMeasurementConfig, "transport measurements reject whitespace-only config keys");
        List<KingTransportMeasurement> absentRun =
                ev.windowForRun(uri("v1"), "xray", "not-recorded", NOW + 20);
        check(absentRun.isEmpty(), "unknown run returns an empty scoped snapshot");
        check(ev.runCount() >= 15, "run-scoped reads do not delete measurement history");

        // 12. Run-bound selection cannot reuse a passing measurement from an earlier execution.
        KingSelectionGate boundGate = new KingSelectionGate(p, ev, true);
        KingSelectionGate.Decision oldRunOnly =
                boundGate.chooseRunBound("xray", 408, NOW + 20, null, legacyOrder, null, "current-run");
        check(oldRunOnly.source == KingSelectionGate.Source.LEGACY_FALLBACK
                        && "NO_ELIGIBLE".equals(oldRunOnly.reason)
                        && oldRunOnly.order == legacyOrder,
                "previous-run measurements cannot authorize a new run");

        // A measurement explicitly recorded for the active run becomes eligible without deleting history.
        for (int i = 0; i < 3; i++) {
            ev.record(new KingTransportMeasurement(uri("v1"), "xray", "current-run", NOW + 12 + i,
                    KingTransportMeasurement.Failure.NONE, 25.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, true, true, true, Boolean.TRUE, Boolean.TRUE));
            ev.record(new KingTransportMeasurement(uri("v2"), "xray", "current-run", NOW + 12 + i,
                    KingTransportMeasurement.Failure.NONE, 24.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, true, true, true, Boolean.TRUE, Boolean.TRUE));
        }
        KingSelectionGate.Decision currentRun =
                boundGate.chooseRunBound("xray", 409, NOW + 20, null, legacyOrder, null, "current-run");
        check(currentRun.source == KingSelectionGate.Source.PIPELINE,
                "current-run evidence enables the run-bound pipeline");
        check(contains(currentRun.order, uri("v1")) && contains(currentRun.order, uri("v2")),
                "run-bound pipeline offers candidates measured in the current run");

        boolean rejectedRunId = false;
        try {
            boundGate.chooseRunBound("xray", 410, NOW + 20, null, legacyOrder, null, "");
        } catch (IllegalArgumentException expected) {
            rejectedRunId = true;
        }
        check(rejectedRunId, "run-bound selection requires a non-empty run id");
        boolean rejectedBlankRunId = false;
        try {
            boundGate.chooseRunBound("xray", 411, NOW + 20, null, legacyOrder, null, "   ");
        } catch (IllegalArgumentException expected) {
            rejectedBlankRunId = true;
        }
        check(rejectedBlankRunId, "run-bound selection rejects whitespace-only run ids");
        boolean rejectedBlankRepositoryRunId = false;
        try {
            ev.windowForRun(uri("v1"), "xray", "   ", NOW + 20);
        } catch (IllegalArgumentException expected) {
            rejectedBlankRepositoryRunId = true;
        }
        check(rejectedBlankRepositoryRunId, "repository run snapshots reject whitespace-only run ids");

        // 13. The selection owner is the single write/read boundary for run-scoped evidence.
        KingSelectionOwner owner = new KingSelectionOwner(new KingResourceRegistry(),
                new KingEvidenceRepository(), true);
        KingTransportMeasurement ownerMeasurement = new KingTransportMeasurement(
                uri("owner"), "xray", "owner-run", NOW + 30,
                KingTransportMeasurement.Failure.NONE, 18.0, 1_048_576L, 1_000_000_000L, 3, 0,
                true, true, true, true, Boolean.TRUE, Boolean.TRUE);
        owner.recordMeasurement(ownerMeasurement);
        List<KingTransportMeasurement> ownerSnapshot =
                owner.evidenceForRun(uri("owner"), "xray", "owner-run", NOW + 30);
        check(ownerSnapshot.size() == 1 && ownerSnapshot.get(0) == ownerMeasurement,
                "selection owner records and exposes current-run evidence");
        boolean immutableOwnerSnapshot = false;
        try {
            ownerSnapshot.clear();
        } catch (UnsupportedOperationException expected) {
            immutableOwnerSnapshot = true;
        }
        check(immutableOwnerSnapshot, "selection owner evidence snapshots are immutable");
        long beforeInvalidBatchRevision = owner.evidence().revision();
        owner.recordMeasurements(java.util.Collections.<KingTransportMeasurement>emptyList());
        check(owner.evidence().revision() == beforeInvalidBatchRevision,
                "empty evidence batch does not invalidate selection caches");
        int beforeInvalidBatch = owner.evidence().runCount();
        boolean rejectedPartialBatch = false;
        try {
            owner.recordMeasurements(java.util.Arrays.asList(
                    new KingTransportMeasurement(uri("batch-a"), "xray", "batch-run", NOW + 31,
                            KingTransportMeasurement.Failure.NONE, 12.0, 0L, 0L, 1, 0,
                            true, true, true, true, Boolean.TRUE, Boolean.TRUE),
                    null));
        } catch (IllegalArgumentException expected) {
            rejectedPartialBatch = true;
        }
        check(rejectedPartialBatch && owner.evidence().runCount() == beforeInvalidBatch,
                "invalid evidence batch is rejected before any mutation");
        check(owner.evidence().revision() == beforeInvalidBatchRevision,
                "invalid evidence batch leaves repository revision unchanged");
        owner.recordMeasurements(java.util.Arrays.asList(
                new KingTransportMeasurement(uri("batch-a"), "xray", "batch-run", NOW + 32,
                        KingTransportMeasurement.Failure.NONE, 12.0, 0L, 0L, 1, 0,
                        true, true, true, true, Boolean.TRUE, Boolean.TRUE),
                new KingTransportMeasurement(uri("batch-b"), "xray", "batch-run", NOW + 32,
                        KingTransportMeasurement.Failure.NONE, 13.0, 0L, 0L, 1, 0,
                        true, true, true, true, Boolean.TRUE, Boolean.TRUE)));
        check(owner.evidence().runCount() == beforeInvalidBatch + 2,
                "selection owner records a complete evidence batch");

        System.out.println("OK KingSelectionGateCheck " + checks + " checks");
    }

    private static boolean contains(List<KingFailoverPlanner.Candidate> list, String config) {
        for (KingFailoverPlanner.Candidate c : list) {
            if (c.config.equals(config)) return true;
        }
        return false;
    }
}
