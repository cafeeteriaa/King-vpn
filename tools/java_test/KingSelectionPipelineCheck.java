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

        // Cancellation: a cancelled run reports CANCELLED with nothing, and is never cached.
        KingSelectionPipeline.Result c1 = p.run("xray", 400, NOW + 1, () -> true);
        check(c1.status.equals("CANCELLED") && c1.ordered.isEmpty(), "cancelled run returns nothing");
        KingSelectionPipeline.Result c2 = p.run("xray", 400, NOW + 1, null);
        check(c2.status.equals("OK") && !c2.fromCache, "a cancelled run is not cached");

        // Empty: nothing selectable yet.
        KingResourceRegistry none = new KingResourceRegistry();
        none.add(uri, "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW);
        KingSelectionPipeline.Result empty = new KingSelectionPipeline(none, ev).run("xray", 10, NOW, null);
        check(empty.status.equals("EMPTY") && empty.ordered.isEmpty() && empty.selectable == 0,
                "unverified resources are not selectable");

        // Inputs: unknown core and invalid limit are refused.
        expectIae(() -> p.run("no_such_core", 10, NOW, null), "unknown core refused");
        expectIae(() -> p.run("xray", 0, NOW, null), "limit 0 refused");
        expectIae(() -> p.run("xray", 501, NOW, null), "limit above 500 refused");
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
        check(bounded.truncated && bounded.resourcesSeen == 5 && bounded.selectable == 5
                        && bounded.ordered.isEmpty(),
                "resource budget reports partial candidates without publishing a partial ranking");
        // Budget is exact, not approximate: a budget of 7 with batches of 5 scans exactly 7 entries.
        KingSelectionPipeline.Result exact = new KingSelectionPipeline(many, new KingEvidenceRepository(), 7)
                .run("xray", 5, NOW, null);
        check(exact.truncated && exact.resourcesSeen == 7 && exact.selectable == 7
                        && exact.ordered.isEmpty(),
                "exact budget is enforced and partial candidates remain unranked until completion");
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

        KingResourceRegistry elastic = new KingResourceRegistry(30, 2L * 1024L * 1024L);
        KingSelectionPipeline elasticPipeline = new KingSelectionPipeline(elastic, new KingEvidenceRepository(), 25);
        check(elasticPipeline.maxResources() == 25,
                "pipeline scan budget follows runtime-configured registry capacity");

        // Resumable scan: bounded runs expose an opaque cursor and subsequent runs continue after it.
        KingResourceRegistry resumable = new KingResourceRegistry();
        for (int i = 0; i < 12; i++) {
            String id = resumable.add("vless://" + UUID + "@resume" + i + ".example:443?security=tls#r" + i,
                    "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
            check(resumable.markVerified(id, FULL, NOW), "resumable resource verified");
        }
        KingSelectionPipeline resumablePipeline = new KingSelectionPipeline(resumable, new KingEvidenceRepository(), 5);
        KingSelectionPipeline.Result pageOne = resumablePipeline.run("xray", 5, NOW, null, null, null);
        check(pageOne.truncated && pageOne.continuationCursor != null && pageOne.resourcesSeen == 5,
                "first bounded scan returns continuation cursor");
        KingSelectionPipeline.Result pageTwo = resumablePipeline.run("xray", 5, NOW, null, null, pageOne.continuationCursor, pageOne.continuationRevision);
        check(pageTwo.truncated && pageTwo.continuationCursor != null && pageTwo.resourcesSeen == 10,
                "second bounded scan resumes after first cursor");
        KingSelectionPipeline.Result pageThree = resumablePipeline.run("xray", 5, NOW, null, null, pageTwo.continuationCursor, pageTwo.continuationRevision);
        check(!pageThree.truncated && pageThree.continuationCursor == null && pageThree.resourcesSeen == 12,
                "final bounded scan reaches listing end");
        check(pageOne.ordered.isEmpty() && pageTwo.ordered.isEmpty(),
                "partial pages never expose a misleading page-local ranking");
        check(pageThree.ordered.size() == 12 && pageThree.selectable == 12
                        && pageThree.resourcesSeen == 12 && !pageThree.truncated,
                "final continuation ranks the complete accumulated snapshot exactly once");

        // A continuation is bound to the exact registry revision that issued it.
        KingSelectionPipeline.Result staleFirst = resumablePipeline.run("xray", 5, NOW + 2, null, null, null);
        check(staleFirst.truncated && staleFirst.continuationRevision == resumable.revision(),
                "continuation records its registry revision");
        resumable.add("vless://"+UUID+"@mutation.example:443?security=tls#mutation", "xray",
                KingResourceRegistry.Kind.ONLINE, "file", NOW + 3);
        KingSelectionPipeline.Result staleResume = resumablePipeline.run("xray", 5, NOW + 4, null, null,
                staleFirst.continuationCursor, staleFirst.continuationRevision);
        check(staleResume.status.equals("SNAPSHOT_CHANGED") && staleResume.ordered.isEmpty()
                        && !staleResume.fromCache,
                "registry mutation invalidates a prior continuation instead of mixing snapshots");
        KingSelectionPipeline.Result restarted = resumablePipeline.run("xray", 5, NOW + 5, null);
        while (restarted.truncated && restarted.continuationCursor != null) {
            restarted = resumablePipeline.run("xray", 5, NOW + 5, null, null,
                    restarted.continuationCursor, restarted.continuationRevision);
            check(restarted.status.equals("OK") || restarted.status.equals("EMPTY"),
                    "fresh scan continuation remains on the stable snapshot");
        }
        check(restarted.status.equals("OK") && restarted.resourcesSeen == 12
                        && restarted.selectable == 12 && restarted.ordered.size() == 12 && !restarted.truncated,
                "fresh scan after invalidation returns all 12 verified resources and excludes the unverified insertion");

        KingResourceRegistry ttlRegistry = new KingResourceRegistry();
        for (int i = 0; i < 6; i++) {
            String id = ttlRegistry.add("vless://" + UUID + "@ttl" + i + ".example:443?security=tls#t" + i,
                    "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
            check(ttlRegistry.markVerified(id, FULL, NOW), "TTL scan resource verified");
        }
        KingSelectionPipeline ttlPipeline = new KingSelectionPipeline(ttlRegistry, new KingEvidenceRepository(), 3);
        KingSelectionPipeline.Result ttlFirst = ttlPipeline.run("xray", 3, NOW, null, null, null);
        check(ttlFirst.truncated && ttlFirst.continuationCursor != null,
                "TTL scan creates a bounded continuation session");
        KingSelectionPipeline.Result expiredContinuation = ttlPipeline.run("xray", 3,
                NOW + 60_001L, null, null, ttlFirst.continuationCursor, ttlFirst.continuationRevision);
        check(expiredContinuation.status.equals("CONTINUATION_EXPIRED")
                        && expiredContinuation.ordered.isEmpty(),
                "expired continuation fails explicitly instead of ranking a partial page");

        System.out.println("KingSelectionPipelineCheck OK: " + checks + " checks");
    }
}
