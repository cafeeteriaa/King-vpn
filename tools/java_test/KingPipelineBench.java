package com.kingvpn.king_vpn;

/**
 * Benchmark for the selection pipeline at 5000 registry resources. Every candidate within the configured safety ceiling
 * must reach ranking. Pure Java, run on the host JVM.
 * These numbers describe this host only; they are not device measurements. Each cache-miss run uses a different batch
 * size so the pipeline cache cannot answer for it.
 */
public final class KingPipelineBench {
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final KingCapabilityState.Evidence FULL =
            new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);

    private static void check(boolean cond, String name) {
        if (!cond) {
            System.out.println("bench check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        int resources = 5000;
        KingResourceRegistry r = new KingResourceRegistry();
        long t0 = System.nanoTime();
        for (int i = 0; i < resources; i++) {
            String id = r.add("vless://" + UUID + "@h" + i + ".example:443?security=tls#n" + i, "xray",
                    KingResourceRegistry.Kind.ONLINE, "bench", NOW).resourceIds.get(0);
            r.markVerified(id, FULL, NOW);
        }
        long fill = System.nanoTime() - t0;
        KingEvidenceRepository ev = new KingEvidenceRepository();
        KingSelectionPipeline p = new KingSelectionPipeline(r, ev);
        System.out.printf("setup: %d verified resources in %.1f ms%n", resources, fill / 1e6);

        // Cache-miss runs: distinct batch sizes, identical data.
        int[] batches = {500, 499, 498, 497, 496};
        long total = 0;
        long min = Long.MAX_VALUE;
        long max = 0;
        KingSelectionPipeline.Result last = null;
        for (int b : batches) {
            long s = System.nanoTime();
            last = p.run("xray", b, NOW, null);
            long d = System.nanoTime() - s;
            check(!last.fromCache, "cache miss for batch " + b);
            total += d;
            min = Math.min(min, d);
            max = Math.max(max, d);
        }
        check("OK".equals(last.status), "cold run status OK");
        int expectedCandidates = Math.min(resources, KingSelectionPipeline.MAX_CANDIDATES);
        if (last.selectable != expectedCandidates || last.ordered.size() != expectedCandidates) {
            System.out.printf("candidate diagnostics: status=%s selectable=%d ordered=%d resourcesSeen=%d outboundsSeen=%d rejected=%s%n",
                    last.status, last.selectable, last.ordered.size(), last.resourcesSeen, last.outboundsSeen,
                    last.rejected);
        }
        check(last.selectable == expectedCandidates && last.ordered.size() == expectedCandidates,
                expectedCandidates + " candidates ranked without an obsolete fixed cap");
        check(last.resourcesSeen == 5000 && !last.truncated, "all 5000 resources scanned, not truncated");
        check(last.rejected.get("CANDIDATE_CAP") == null || last.rejected.get("CANDIDATE_CAP") == 0,
                "no candidates rejected below the configured safety ceiling");
        System.out.printf("cold run (cache miss, 5000 resources, all candidates within configured ceiling): avg %.1f ms, min %.1f ms, max %.1f ms over %d runs%n",
                total / 1e6 / batches.length, min / 1e6, max / 1e6, batches.length);

        // Cache hit.
        long s = System.nanoTime();
        KingSelectionPipeline.Result hit = p.run("xray", 500, NOW, null);
        long hitNs = System.nanoTime() - s;
        check(hit.fromCache, "repeat request served from cache");
        System.out.printf("cache hit: %.3f ms%n", hitNs / 1e6);

        // Scan-only cost: the registry paging the pipeline performs, without candidate work.
        long sc = System.nanoTime();
        String cursor = null;
        int seen = 0;
        int pages = 0;
        while (true) {
            KingResourceRegistry.SelectableBatch sbatch = r.selectableBatch("xray", cursor, 500, NOW);
            seen += sbatch.scanned;
            pages++;
            if (sbatch.nextCursor == null) break;
            cursor = sbatch.nextCursor;
        }
        long scanNs = System.nanoTime() - sc;
        check(seen == 5000, "scan covers 5000 listing entries");
        System.out.printf("registry scan only: %d pages, %.1f ms%n", pages, scanNs / 1e6);

        // Resource budget smaller than the listing: truncation is reported.
        KingSelectionPipeline small = new KingSelectionPipeline(r, ev, 1000);
        KingSelectionPipeline.Result cut = small.run("xray", 500, NOW, null);
        check(cut.truncated && cut.resourcesSeen == 1000, "resource budget truncates and reports it");
        System.out.printf("budgeted run (1000 of 5000): truncated=%s resourcesSeen=%d selectable=%d%n",
                cut.truncated, cut.resourcesSeen, cut.selectable);

        Runtime rt = Runtime.getRuntime();
        System.gc();
        System.out.printf("heap in use after runs: %.1f MB (JVM, host)%n",
                (rt.totalMemory() - rt.freeMemory()) / (1024.0 * 1024.0));
        System.out.println("OK KingPipelineBench");
    }
}
