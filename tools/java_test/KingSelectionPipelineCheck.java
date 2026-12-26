package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/** End-to-end chain from the registry to ranked failover order: evidence isolation, cache, cancellation and caps. */
public final class KingSelectionPipelineCheck {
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

    private static void expectIae(Runnable r, String name) {
        checks++;
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        System.out.println("check failed (no IAE): " + name);
        System.exit(1);
    }

    private static String vlessOut(String tag, String host) {
        return "{\"type\":\"vless\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}";
    }

    private static String trojanOut(String tag, String host) {
        return "{\"type\":\"trojan\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"password\":\"pw\"}";
    }

    private static String wrap(String outboundJson) {
        return "{\"outbounds\":[" + outboundJson + "]}";
    }

    private static KingTransportMeasurement transportFailure(String config, String core, long at) {
        return new KingTransportMeasurement(config, core, "run-" + at, at,
                KingTransportMeasurement.Failure.TRANSPORT, Double.NaN, 0L, 0L, 1, 1,
                true, false, true, true, null, null);
    }

    private static int indexOf(List<KingFailoverPlanner.Candidate> list, String config) {
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).config.equals(config)) return i;
        }
        return -1;
    }

    public static void main(String[] args) {
        check(KingSelectionPipeline.saturatedIncrement(0) == 1,
                "pipeline counter increments normally");
        check(KingSelectionPipeline.saturatedIncrement(Integer.MAX_VALUE) == Integer.MAX_VALUE,
                "pipeline counter saturates instead of overflowing");
        String mixed = "{\"outbounds\":[" + vlessOut("proxy-a", "a.example") + "," + trojanOut("proxy-b", "b.example")
                + ",{\"type\":\"direct\",\"tag\":\"direct\"}],\"route\":{\"final\":\"proxy-a\"}}";
        String uri = "vless://" + UUID + "@c.example:443?security=tls#c";

        KingResourceRegistry r = new KingResourceRegistry();
        String r1 = r.add(mixed, "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        String r2 = r.add(uri, "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(r1, FULL, NOW) && r.markVerified(r2, FULL, NOW), "both resources verified");

        KingEvidenceRepository ev = new KingEvidenceRepository();
        KingSelectionPipeline p = new KingSelectionPipeline(r, ev);

        // Baseline run: three selectable candidates, the non-proxy rejected by reason.
        KingSelectionPipeline.Result base = p.run("xray", 500, NOW, null);
        check(base.status.equals("OK") && !base.fromCache, "baseline run OK and fresh");
        check(base.ordered.size() == 3, "three selectable candidates in the order");
        check(base.resourcesSeen == 2 && base.outboundsSeen == 4 && base.selectable == 3, "stage counts");
        check(base.rejected.get("NOT_PROXY") == 1 && base.rejected.size() == 1, "rejection reasons counted");
        String configA = wrap(KingConfigDocument.parse(mixed).outbounds().get(0).json());
        String configB = wrap(KingConfigDocument.parse(mixed).outbounds().get(1).json());
        String configC = uri; // a single-link resource is its own identity
        check(indexOf(base.ordered, configA) >= 0 && indexOf(base.ordered, configB) >= 0,
                "wrapper configs are the pipeline identities");
        check(indexOf(base.ordered, configC) >= 0, "single-link resource is in the order");

        // Cache: an identical request within the TTL is served from cache.
        KingSelectionPipeline.Result again = p.run("xray", 500, NOW, null);
        check(again.fromCache && again.ordered.equals(base.ordered), "identical request served from cache");

        // Evidence isolation: a transport failure on proxy-a moves only proxy-a, behind the unmeasured candidates.
        ev.record(transportFailure(configA, "xray", NOW));
        KingSelectionPipeline.Result afterFail = p.run("xray", 500, NOW, null);
        check(!afterFail.fromCache, "new evidence invalidates the cache");
        int ia = indexOf(afterFail.ordered, configA);
        check(ia > indexOf(afterFail.ordered, configB) && ia > indexOf(afterFail.ordered, configC),
                "measured transport failure ranks behind unmeasured candidates");
        int bcBefore = indexOf(base.ordered, configB) < indexOf(base.ordered, configC) ? 1 : -1;
        int bcAfter = indexOf(afterFail.ordered, configB) < indexOf(afterFail.ordered, configC) ? 1 : -1;
        check(bcBefore == bcAfter, "evidence for one outbound does not reorder the others");
        check(ev.window(configB, "xray", NOW).isEmpty() && ev.window(configC, "xray", NOW).isEmpty(),
                "no evidence was attributed to the other outbounds");

        // Registry changes invalidate the cache: a new verified resource is in the next order.
        String r3 = r.add("vless://" + UUID + "@x.example:443?security=tls#x", "xray",
                KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(!p.run("xray", 500, NOW, null).fromCache, "registry revision change invalidates the cache");
        check(r.markVerified(r3, FULL, NOW), "third resource verified");
        KingSelectionPipeline.Result grown = p.run("xray", 500, NOW, null);
        check(!grown.fromCache && grown.selectable == 4 && grown.ordered.size() == 4, "verified resource joins the order");

        // TTL: a cached result expires after CACHE_TTL_MS.
        KingSelectionPipeline.Result t0 = p.run("xray", 500, NOW, null);
        check(t0.fromCache, "same request cached");
        check(!p.run("xray", 500, NOW + KingSelectionPipeline.CACHE_TTL_MS, null).fromCache,
                "cache expires after its TTL");
        check(((Long) p.diagnosticsSnapshot().get("cacheExpiredEvictions")) >= 1L,
                "expired cache entries are evicted and counted during housekeeping");
        check(((Integer) p.diagnosticsSnapshot().get("cacheEntries")) <= 16,
                "cache housekeeping preserves the hard LRU entry bound");
        KingSelectionPipeline clockRollbackCache = new KingSelectionPipeline(new KingResourceRegistry(),
                new KingEvidenceRepository());
        check(clockRollbackCache.run("xray", 10, NOW + 100, null).status.equals("EMPTY"),
                "clock rollback fixture populates an empty-result cache entry");
        KingSelectionPipeline.Result afterClockRollback = clockRollbackCache.run("xray", 10, NOW + 99, null);
        check(afterClockRollback.status.equals("EMPTY") && !afterClockRollback.fromCache
                        && ((Long) clockRollbackCache.diagnosticsSnapshot().get("cacheExpiredEvictions")) == 1L,
                "monotonic clock regression evicts future-dated cache entries instead of reusing them");

        // Cancellation: a cancelled run reports CANCELLED with nothing, and is never cached.
        KingSelectionPipeline.Result c1 = p.run("xray", 400, NOW + 1, () -> true);
        check(c1.status.equals("CANCELLED") && c1.ordered.isEmpty(), "cancelled run returns nothing");
        KingSelectionPipeline.Result c2 = p.run("xray", 400, NOW + 1, null);
        check(c2.status.equals("OK") && !c2.fromCache, "a cancelled run is not cached");
        KingSelectionPipeline callbackFailurePipeline = new KingSelectionPipeline(r, ev);
        KingSelectionPipeline.Result callbackFailure = callbackFailurePipeline.run("xray", 400, NOW + 2, () -> {
            throw new IllegalStateException("cancellation source unavailable");
        });
        check(callbackFailure.status.equals("CANCELLED") && callbackFailure.ordered.isEmpty(),
                "cancellation callback failure stops selection fail-closed");
        check("CANCELLED".equals(callbackFailurePipeline.diagnosticsSnapshot().get("lastStatus")),
                "cancellation callback failure is retained in diagnostics");
        boolean fatalCallbackPropagated = false;
        try {
            callbackFailurePipeline.run("xray", 400, NOW + 2, () -> { throw new LinkageError("fatal runtime failure"); });
        } catch (LinkageError expected) {
            fatalCallbackPropagated = true;
        }
        check(fatalCallbackPropagated, "fatal JVM errors from cancellation callbacks are not swallowed");
        KingResourceRegistry oneEvidenceResource = new KingResourceRegistry();
        String oneEvidenceId = oneEvidenceResource.add("vless://" + UUID + "@late-cancel.example:443?security=tls#late",
                "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(oneEvidenceResource.markVerified(oneEvidenceId, FULL, NOW),
                "late cancellation fixture resource is verified");
        final int[] lateCancellationPolls = {0};
        KingSelectionPipeline.Result cancelledDuringEvidence = new KingSelectionPipeline(oneEvidenceResource,
                new KingEvidenceRepository()).run("xray", 400, NOW + 3, () -> ++lateCancellationPolls[0] >= 5);
        check(cancelledDuringEvidence.status.equals("CANCELLED") && cancelledDuringEvidence.ordered.isEmpty(),
                "cancellation raised during evidence evaluation prevents ranked results from being published");

        // Empty: nothing selectable yet.
        KingResourceRegistry none = new KingResourceRegistry();
        none.add(uri, "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW);
        KingSelectionPipeline.Result empty = new KingSelectionPipeline(none, ev).run("xray", 10, NOW, null);
        check(empty.status.equals("EMPTY") && empty.ordered.isEmpty() && empty.selectable == 0,
                "unverified resources are not selectable");

        // Inputs: unknown core and invalid limit are refused.
        expectIae(() -> p.run("no_such_core", 10, NOW, null), "unknown core refused");
        expectIae(() -> p.run("xray", 0, NOW, null), "limit 0 refused");
        check(p.run("xray", 501, NOW, null).status.equals("OK"), "batch sizes above the former 500 ceiling are accepted");
        expectIae(() -> p.run("xray", 10, -1L, null), "negative timestamp refused before registry mutation");

        // A cancelled caller must not receive a successful cached result.
        KingSelectionPipeline cancellationCache = new KingSelectionPipeline(r, ev);
        KingSelectionPipeline.Result cacheWarm = cancellationCache.run("xray", 500, NOW, null);
        check(cacheWarm.status.equals("OK"), "cache cancellation fixture warms an OK result");
        KingSelectionPipeline.Result cancelledCache = cancellationCache.run("xray", 500, NOW + 1, () -> true);
        check(cancelledCache.status.equals("CANCELLED") && !cancelledCache.fromCache
                        && cancelledCache.ordered.isEmpty(),
                "cancellation takes precedence over an otherwise valid cache hit");
        check(((Long) cancellationCache.diagnosticsSnapshot().get("cancelledRuns")) == 1L,
                "cancelled cache request is counted as cancelled");
        expectIae(() -> new KingSelectionPipeline(null, ev), "null registry refused");

        // Candidate scale: all 2100 outbounds in one resource reach ranking (below the explicit resource-safe ceiling).
        StringBuilder sb = new StringBuilder("{\"outbounds\":[");
        for (int i = 0; i < 2100; i++) {
            if (i > 0) sb.append(',');
            sb.append("{\"type\":\"vless\",\"tag\":\"p").append(i).append("\",\"server\":\"h").append(i)
                    .append(".example\",\"server_port\":443,\"uuid\":\"").append(UUID).append("\"}");
        }
        sb.append("]}");
        KingResourceRegistry big = new KingResourceRegistry();
        String bid = big.add(sb.toString(), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(big.markVerified(bid, FULL, NOW), "big resource verified");
        KingSelectionPipeline.Result capped = new KingSelectionPipeline(big, new KingEvidenceRepository())
                .run("xray", 10, NOW, null);
        check(capped.selectable == 2100, "all 2100 candidates are evaluated");
        check(capped.rejected.get("CANDIDATE_CAP") == null, "no artificial candidate cap drops candidates");
        check(capped.ordered.size() == 2100,
                "ranking receives all 2100 candidates, not an arbitrary prefix");
        check(capped.rejected.get("WINDOW_CAP") == null, "no window drop for 2100 candidates");
        check(!capped.truncated, "one resource with 2100 outbounds is fully read");

        // Regression: resources beyond the first 500-entry page are evaluated, not dropped by listing order.
        KingResourceRegistry many = new KingResourceRegistry();
        for (int i = 0; i < 501; i++) {
            String id = many.add("vless://" + UUID + "@m" + i + ".example:443?security=tls#m" + i, "xray",
                    KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
            check(many.markVerified(id, FULL, NOW), "bulk resource verified");
        }
        KingSelectionPipeline.Result all = new KingSelectionPipeline(many, new KingEvidenceRepository())
                .run("xray", 100, NOW, null);
        check(all.status.equals("OK") && all.resourcesSeen == 501 && all.selectable == 501,
                "resource 501 is evaluated, not dropped");
        check(all.ordered.size() == 501 && !all.truncated, "every resource beyond the first page is ranked");

        // Resource budget: scanning stops at the configured budget and says so; nothing is silently skipped.
        KingSelectionPipeline.Result bounded = new KingSelectionPipeline(many, new KingEvidenceRepository(), 5)
                .run("xray", 5, NOW, null);
        check(bounded.truncated && bounded.resourcesSeen == 5 && bounded.ordered.size() == 5,
                "resource budget truncates and reports it");
        // Budget is exact, not approximate: a budget of 7 with batches of 5 scans exactly 7 entries.
        KingSelectionPipeline.Result exact = new KingSelectionPipeline(many, new KingEvidenceRepository(), 7)
                .run("xray", 5, NOW, null);
        check(exact.truncated && exact.resourcesSeen == 7 && exact.ordered.size() == 7,
                "budget is enforced exactly, the last batch is clamped");
        check(new KingSelectionPipeline(many, new KingEvidenceRepository()).maxResources()
                == KingSelectionPipeline.MAX_RESOURCES, "default resource budget is the documented constant");
        expectIae(() -> new KingSelectionPipeline(many, new KingEvidenceRepository(), 0), "budget 0 refused");
        expectIae(() -> new KingSelectionPipeline(many, new KingEvidenceRepository(),
                KingSelectionPipeline.MAX_RESOURCE_CEILING + 1), "budget above ceiling refused");

        // Snapshot change: a resource that disappears between batches makes the run fail closed, uncached.
        // Listing puts selectable (verified) entries first, so four verified resources precede four unverified ones.
        // Only an unverified resource can be rejected (VERIFIED -> REJECTED is refused by the state machine), so the
        // anchor at position five, the last entry of the first batch of five, is an unverified resource.
        KingResourceRegistry snap = new KingResourceRegistry();
        for (int i = 0; i < 4; i++) {
            String id = snap.add("vless://" + UUID + "@s" + i + ".example:443?security=tls#s" + i, "xray",
                    KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
            check(snap.markVerified(id, FULL, NOW), "snapshot resource verified");
        }
        for (int i = 4; i < 8; i++) {
            snap.add("vless://" + UUID + "@s" + i + ".example:443?security=tls#s" + i, "xray",
                    KingResourceRegistry.Kind.ONLINE, "file", NOW);
        }
        String anchor = snap.page("xray", null, 5).nextCursor;
        // The first cancellation poll happens before batch 1 is read; the second happens while batch 1 is
        // being processed, so the anchor disappears after it was read and before batch 2 asks for it.
        final int[] polls = {0};
        KingSelectionPipeline.Result changed = new KingSelectionPipeline(snap, new KingEvidenceRepository())
                .run("xray", 5, NOW, () -> {
                    if (++polls[0] == 2) {
                        snap.markInvalid(anchor, "removed mid-run");
                    }
                    return false;
                });
        check(changed.status.equals("SNAPSHOT_CHANGED") && changed.ordered.isEmpty(),
                "vanished cursor fails closed");
        check(!changed.fromCache && changed.status.equals("SNAPSHOT_CHANGED"), "snapshot failure is not served from cache");
        // Insertion during a scan: a new resource added between batches changes the registry revision, so the
        // run is discarded even though no cursor disappeared. Otherwise batches could be mixed.
        KingResourceRegistry grow = new KingResourceRegistry();
        for (int i = 0; i < 8; i++) {
            String id = grow.add("vless://" + UUID + "@g" + i + ".example:443?security=tls#g" + i, "xray",
                    KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
            check(grow.markVerified(id, FULL, NOW), "growth resource verified");
        }
        final int[] growPolls = {0};
        KingSelectionPipeline.Result inserted = new KingSelectionPipeline(grow, new KingEvidenceRepository())
                .run("xray", 5, NOW, () -> {
                    if (++growPolls[0] == 2) {
                        grow.add("vless://" + UUID + "@gx.example:443?security=tls#gx", "xray",
                                KingResourceRegistry.Kind.ONLINE, "file", NOW);
                    }
                    return false;
                });
        check(inserted.status.equals("SNAPSHOT_CHANGED") && inserted.ordered.isEmpty() && !inserted.fromCache,
                "insertion during the scan is discarded, not ranked, not cached");
        KingSelectionPipeline.Result afterInsert = new KingSelectionPipeline(grow, new KingEvidenceRepository())
                .run("xray", 5, NOW, null);
        check(afterInsert.status.equals("OK") && afterInsert.ordered.size() == 8 && afterInsert.selectable == 8,
                "next run over the stable listing ranks the 8 verified resources; the unverified insertion stays out");

        KingSelectionPipeline.Result settled = new KingSelectionPipeline(snap, new KingEvidenceRepository())
                .run("xray", 5, NOW, null);
        check(settled.status.equals("OK") && settled.selectable == 4 && settled.ordered.size() == 4,
                "after the change the next run ranks the four verified resources");


        java.util.Map<String, Object> diagnosticSnapshot = p.diagnosticsSnapshot();
        check(((Integer) diagnosticSnapshot.get("schemaVersion")) == 1,
                "pipeline diagnostics schema version is exposed");
        check(((Long) diagnosticSnapshot.get("totalRuns")) >= 1L,
                "pipeline diagnostics count executions");
        check(((Long) diagnosticSnapshot.get("totalDurationMs"))
                        >= ((Long) diagnosticSnapshot.get("maxDurationMs")),
                "pipeline total duration is not below maximum duration");        check("FAILED".equals(diagnosticSnapshot.get("lastStatus")),
                "pipeline diagnostics retain the most recent failed invocation");
        check(((Long) diagnosticSnapshot.get("failedRuns")) >= 3L,
                "invalid pipeline invocations are counted as failures");
        check(((Long) diagnosticSnapshot.get("totalResourcesSeen")) >= 1L
                        && ((Long) diagnosticSnapshot.get("totalSelectable")) >= 1L,
                "pipeline diagnostics aggregate evaluated work");
        check(((Long) diagnosticSnapshot.get("lastRunDurationMs")) >= 0L,
                "pipeline diagnostics expose the latest run duration");        java.util.Map<?, ?> rejectedTotals = (java.util.Map<?, ?>) diagnosticSnapshot.get("rejectedTotals");
        check(((Long) rejectedTotals.get("NOT_PROXY")) >= 1L,
                "pipeline diagnostics aggregate rejection reasons across runs");
        boolean rejectionSnapshotImmutable = false;
        try { ((java.util.Map) rejectedTotals).put("MUTATED", 1L); }
        catch (UnsupportedOperationException expected) { rejectionSnapshotImmutable = true; }
        check(rejectionSnapshotImmutable, "aggregated rejection diagnostics are immutable");
        boolean diagnosticsImmutable = false;
        try { diagnosticSnapshot.put("totalRuns", 0L); }
        catch (UnsupportedOperationException expected) { diagnosticsImmutable = true; }
        check(diagnosticsImmutable, "pipeline diagnostics are immutable");
        List<KingFailoverPlanner.Candidate> mutableResultOrder = new ArrayList<>();
        KingSelectionPipeline.Result immutableResult = new KingSelectionPipeline.Result(
                "OK", mutableResultOrder, 0, 0, 0, new java.util.HashMap<String, Integer>(),
                false, false);
        mutableResultOrder.add(null);
        check(immutableResult.ordered.isEmpty(),
                "pipeline result defensively snapshots the ranked order");
        boolean immutableResultOrder = false;
        try { immutableResult.ordered.add(null); }
        catch (UnsupportedOperationException expected) { immutableResultOrder = true; }
        check(immutableResultOrder, "pipeline result order is immutable");

        System.out.println("KingSelectionPipelineCheck OK: " + checks + " checks");
    }
}
