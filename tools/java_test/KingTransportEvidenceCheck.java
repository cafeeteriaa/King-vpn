package com.kingvpn.king_vpn;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

public final class KingTransportEvidenceCheck {
    private static int checks = 0;
    private static final long NOW = 10_000_000L;
    private static final long MB = 1024L * 1024L;
    private static final KingTransportMeasurement.Failure NONE = KingTransportMeasurement.Failure.NONE;
    private static final KingTransportMeasurement.Failure TRANSPORT = KingTransportMeasurement.Failure.TRANSPORT;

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

    /** A successful run: 1 MB in one second is 8 Mbps. */
    private static KingTransportMeasurement ok(String cfg, String core, String id, long at, double lat,
                                               long bytes, long nanos, int sent, int lost,
                                               boolean runtime, Boolean dnsLeak, Boolean ipLeak) {
        return new KingTransportMeasurement(cfg, core, id, at, NONE, lat, bytes, nanos, sent, lost,
                true, false, true, runtime, dnsLeak, ipLeak);
    }

    private static KingTransportMeasurement plain(String cfg, String core, String id, long at, double lat) {
        return ok(cfg, core, id, at, lat, MB, 1_000_000_000L, 1, 0, false, null, null);
    }

    private static KingTransportMeasurement fail(String cfg, String core, String id, long at,
                                                 KingTransportMeasurement.Failure f) {
        return new KingTransportMeasurement(cfg, core, id, at, f, Double.NaN, 0L, 0L, 1, 1,
                true, false, f != KingTransportMeasurement.Failure.DNS, false, null, null);
    }

    private static List<KingTransportMeasurement> list(KingTransportMeasurement... xs) {
        return new ArrayList<>(Arrays.asList(xs));
    }

    public static void main(String[] args) throws IOException {
        // Invalid timestamps and arithmetic extremes must never become fresh through overflow.
        check(!KingEvidencePolicy.isFresh(1L, Long.MIN_VALUE),
                "negative clock cannot overflow into fresh evidence");
        check(!KingEvidencePolicy.isFresh(0L, 1L), "zero observation timestamp is never fresh");
        check(!KingEvidencePolicy.isFresh(-1L, Long.MAX_VALUE), "negative observation timestamp is never fresh");
        // Policy: freshness boundaries.
        check(KingEvidencePolicy.isFresh(NOW, NOW), "fresh at now");
        check(KingEvidencePolicy.isFresh(NOW - KingEvidencePolicy.TTL_MS, NOW), "fresh exactly at TTL");
        check(!KingEvidencePolicy.isFresh(NOW - KingEvidencePolicy.TTL_MS - 1, NOW), "stale past TTL");
        check(!KingEvidencePolicy.isFresh(NOW + 1, NOW), "future-dated is not fresh");

        // Measurement validation.
        expectIae(() -> ok(null, "xray", "r", NOW, 1, MB, 1, 1, 0, false, null, null), "null configKey");
        expectIae(() -> ok("", "xray", "r", NOW, 1, MB, 1, 1, 0, false, null, null), "empty configKey");
        expectIae(() -> ok("c", " ", "r", NOW, 1, MB, 1, 1, 0, false, null, null), "blank coreId");
        expectIae(() -> ok("c", "xray", "", NOW, 1, MB, 1, 1, 0, false, null, null), "empty runId");
        expectIae(() -> ok("c", "xray", "r", 0L, 1, MB, 1, 1, 0, false, null, null), "zero observedAt");
        expectIae(() -> new KingTransportMeasurement("c", "xray", "r", NOW, null, 1, 0, 0, 1, 0, true, true, true, false, null, null), "null failure");
        expectIae(() -> ok("c", "xray", "r", NOW, -1.0, MB, 1, 1, 0, false, null, null), "negative latency");
        expectIae(() -> ok("c", "xray", "r", NOW, Double.POSITIVE_INFINITY, MB, 1, 1, 0, false, null, null), "infinite latency");
        expectIae(() -> ok("c", "xray", "r", NOW, 1, MB, 0, 1, 0, false, null, null), "bytes without time");
        expectIae(() -> ok("c", "xray", "r", NOW, 1, -1, 0, 1, 0, false, null, null), "negative bytes");
        expectIae(() -> ok("c", "xray", "r", NOW, 1, 0, 0, 2, 3, false, null, null), "lost above sent");
        expectIae(() -> ok("c", "xray", "r", NOW, 1, 0, 0, -1, 0, false, null, null), "negative sent");
        KingTransportMeasurement nanLat = ok("c", "xray", "r", NOW, Double.NaN, 0, 0, 1, 0, false, null, null);
        check(Double.isNaN(nanLat.latencyMs), "NaN latency is accepted as not measured");
        KingTransportMeasurement aliased = ok("c", "ss", "r", NOW, 1, 0, 0, 1, 0, false, null, null);
        check(aliased.coreId.equals("shadowsocks"), "core alias normalized on measurement");

        // Analyzers: throughput median, failure and short-transfer exclusion.
        List<KingTransportMeasurement> thr = list(
                ok("c", "xray", "a", NOW, 5, MB, 1_000_000_000L, 1, 0, false, null, null),        // 8 Mbps
                ok("c", "xray", "b", NOW, 5, 2 * MB, 1_000_000_000L, 1, 0, false, null, null),    // 16 Mbps
                ok("c", "xray", "c", NOW, 5, 3 * MB, 1_000_000_000L, 1, 0, false, null, null));   // 24 Mbps
        double expectedMedian = KingTransportAnalyzers.throughputMbps(thr);
        check(Math.abs(expectedMedian - (2 * MB * 8.0 / 1.0 / 1e6)) < 1e-9, "median of 8/16/24 Mbps is 16 Mbps");
        List<KingTransportMeasurement> withFourMb = new ArrayList<>(thr);
        withFourMb.add(ok("c", "xray", "x", NOW, 5, 4 * MB, 1_000_000_000L, 1, 0, false, null, null));
        check(Math.abs(KingTransportAnalyzers.throughputMbps(withFourMb) - (2.5 * MB * 8.0 / 1e6)) < 1e-9,
                "median of 1, 2, 3 and 4 MB runs is 2.5 MB, so the extra successful run counts");
        check(Math.abs(KingTransportAnalyzers.throughputMbps(list(
                ok("c", "xray", "a", NOW, 5, MB, 1_000_000_000L, 1, 0, false, null, null),
                ok("c", "xray", "b", NOW, 5, 2 * MB, 1_000_000_000L, 1, 0, false, null, null),
                ok("c", "xray", "c", NOW, 5, 3 * MB, 1_000_000_000L, 1, 0, false, null, null),
                fail("c", "xray", "f", NOW, TRANSPORT))) - expectedMedian) < 1e-9, "failed run excluded from throughput");
        check(KingTransportAnalyzers.throughputMbps(list(
                ok("c", "xray", "s", NOW, 5, 100_000, 1_000_000_000L, 1, 0, false, null, null))) == null, "short transfer excluded");
        check(KingTransportAnalyzers.throughputMbps(new ArrayList<KingTransportMeasurement>()) == null, "no throughput is null");

        // Latency: median over successful runs, requires MIN_LATENCY_RUNS.
        check(KingTransportAnalyzers.latencyMs(list(plain("c", "xray", "1", NOW, 10), plain("c", "xray", "2", NOW, 20))) == null,
                "two latency runs is not enough");
        check(KingTransportAnalyzers.latencyMs(list(plain("c", "xray", "1", NOW, 10), plain("c", "xray", "2", NOW, 20),
                plain("c", "xray", "3", NOW, 30))) == 20.0, "median latency of three");
        check(KingTransportAnalyzers.latencyMs(list(plain("c", "xray", "1", NOW, 10), plain("c", "xray", "2", NOW, 20),
                plain("c", "xray", "3", NOW, 30), fail("c", "xray", "f", NOW, TRANSPORT))) == 20.0, "failed run excluded from latency");

        // Loss: requires MIN_LOSS_PROBES.
        check(KingTransportAnalyzers.lossPct(list(ok("c", "xray", "1", NOW, 1, 0, 0, 9, 0, false, null, null))) == null,
                "nine probes is not enough for loss");
        check(KingTransportAnalyzers.lossPct(list(ok("c", "xray", "1", NOW, 1, 0, 0, 10, 1, false, null, null))) == 10.0,
                "one lost of ten is ten percent");
        check(KingTransportAnalyzers.lossPct(list(
                ok("c", "xray", "1", NOW, 1, 0, 0, 5, 1, false, null, null),
                ok("c", "xray", "2", NOW, 1, 0, 0, 5, 0, false, null, null))) == 10.0, "loss summed across runs");

        // Stability: needs MIN_STABILITY_RUNS, equal runs are perfectly stable.
        check(KingTransportAnalyzers.stability(list(plain("c", "xray", "1", NOW, 1), plain("c", "xray", "2", NOW, 1))) == null,
                "two runs is not enough for stability");
        check(Math.abs(KingTransportAnalyzers.stability(list(plain("c", "xray", "1", NOW, 1),
                plain("c", "xray", "2", NOW, 1), plain("c", "xray", "3", NOW, 1))) - 1.0) < 1e-9, "equal runs are stable");
        Double varying = KingTransportAnalyzers.stability(list(
                ok("c", "xray", "1", NOW, 1, MB, 1_000_000_000L, 1, 0, false, null, null),
                ok("c", "xray", "2", NOW, 1, 10 * MB, 1_000_000_000L, 1, 0, false, null, null),
                ok("c", "xray", "3", NOW, 1, 3 * MB, 1_000_000_000L, 1, 0, false, null, null)));
        check(varying != null && varying >= 0.0 && varying < 1.0, "varying runs are less stable, clamped");

        // Repository: order, staleness, key separation, bounds.
        KingEvidenceRepository repo = new KingEvidenceRepository();
        repo.record(plain("A", "xray", "a1", NOW - 1000, 10));
        repo.record(plain("A", "xray", "a2", NOW, 11));
        repo.record(plain("A", "xray", "old", NOW - KingEvidencePolicy.TTL_MS - 5000, 99));
        List<KingTransportMeasurement> wa = repo.window("A", "xray", NOW);
        check(wa.size() == 2 && wa.get(0).runId.equals("a1") && wa.get(1).runId.equals("a2"), "window fresh oldest-first");
        check(repo.window("B", "xray", NOW).isEmpty(), "different config is a different key");
        repo.record(plain("A", "sing_box", "s1", NOW, 12));
        check(repo.window("A", "xray", NOW).size() == 2 && repo.window("A", "sing_box", NOW).size() == 1,
                "different core is a different key");
        repo.record(plain("A", "ss", "ss1", NOW, 13));
        check(repo.window("A", "shadowsocks", NOW).size() == 1, "core alias shares the canonical key");

        KingEvidenceRepository bounded = new KingEvidenceRepository();
        for (int i = 0; i < KingEvidencePolicy.MAX_RUNS_PER_KEY + 5; i++) {
            bounded.record(plain("K", "xray", "r" + i, NOW - 100 + i, 10));
        }
        check(bounded.window("K", "xray", NOW).size() == KingEvidencePolicy.MAX_RUNS_PER_KEY, "runs per key bounded");
        check(bounded.window("K", "xray", NOW).get(0).runId.equals("r5"), "oldest runs dropped first");
        long boundedRevision = bounded.revision();
        int boundedCount = bounded.runCount();
        bounded.record(plain("K", "xray", "replacement", NOW + 100, 10));
        check(bounded.runCount() == boundedCount, "full evidence queue retains its bounded run count");
        check(bounded.revision() > boundedRevision, "replacement at the queue cap advances evidence revision");
        check(bounded.window("K", "xray", NOW + 100).get(boundedCount - 1).runId.equals("replacement"),
                "new evidence replaces the oldest run at the queue cap");
        KingEvidenceRepository many = new KingEvidenceRepository();
        for (int i = 0; i < KingEvidencePolicy.MAX_KEYS + 1; i++) {
            many.record(plain("cfg" + i, "xray", "r", NOW, 10));
        }
        check(many.keyCount() == KingEvidencePolicy.MAX_KEYS, "keys bounded");
        check(many.window("cfg0", "xray", NOW).isEmpty(), "oldest key evicted");

        KingEvidenceRepository pr = new KingEvidenceRepository();
        pr.record(plain("P", "xray", "fresh", NOW, 10));
        pr.record(plain("Q", "xray", "stale", NOW - KingEvidencePolicy.TTL_MS - 1, 10));
        check(pr.pruneExpired(NOW) == 1 && pr.keyCount() == 1, "prune removes stale run and empty key");

        // Atomic replacement: existing content is replaced without leaving a temp/backup file.
        File atomicTarget = new File(System.getProperty("java.io.tmpdir"), "king_atomic_replace_" + System.nanoTime() + ".txt");
        File atomicTmp = new File(atomicTarget.getPath() + ".tmp");
        Files.write(atomicTarget.toPath(), "old".getBytes(StandardCharsets.UTF_8));
        Files.write(atomicTmp.toPath(), "new".getBytes(StandardCharsets.UTF_8));
        KingAtomicFile.replace(atomicTmp, atomicTarget);
        check("new".equals(new String(Files.readAllBytes(atomicTarget.toPath()), StandardCharsets.UTF_8)),
                "atomic replacement installs the complete staged content");
        check(!atomicTmp.exists(), "atomic replacement consumes the staged file");
        check(!new File(atomicTarget.getPath() + ".bak").exists(), "successful replacement leaves no backup");
        atomicTarget.delete();

        // Recovery after a crash between preserving the old target and installing the staged file.
        File recoverTarget = new File(System.getProperty("java.io.tmpdir"),
                "king_atomic_recover_" + System.nanoTime() + ".txt");
        File recoverBackup = new File(recoverTarget.getPath() + ".bak");
        Files.write(recoverBackup.toPath(), "preserved".getBytes(StandardCharsets.UTF_8));
        KingAtomicFile.recoverBackup(recoverTarget);
        check("preserved".equals(new String(Files.readAllBytes(recoverTarget.toPath()), StandardCharsets.UTF_8)),
                "orphan backup is restored when target is absent");
        check(!recoverBackup.exists(), "restored backup is consumed");
        Files.write(recoverBackup.toPath(), "stale".getBytes(StandardCharsets.UTF_8));
        KingAtomicFile.recoverBackup(recoverTarget);
        check("preserved".equals(new String(Files.readAllBytes(recoverTarget.toPath()), StandardCharsets.UTF_8)),
                "existing committed target wins over stale backup");
        check(!recoverBackup.exists(), "stale backup is moved out of the active recovery slot");
        File[] archived = recoverTarget.getParentFile().listFiles((parent, name) ->
                name.startsWith(recoverTarget.getName() + ".bak.recovered."));
        check(archived != null && archived.length == 1
                && "stale".equals(new String(Files.readAllBytes(archived[0].toPath()), StandardCharsets.UTF_8)),
                "stale backup is preserved as a recoverable archive");
        recoverTarget.delete();
        if (archived != null) for (File f : archived) f.delete();

        // Persistence: exact round trip, including hostile text.
        File dir = new File(System.getProperty("java.io.tmpdir"));
        File file = new File(dir, "king_evidence_check_" + System.nanoTime() + ".txt");
        KingEvidenceRepository save = new KingEvidenceRepository();
        String hostile = "vless://tab\tnew\nline \u00fcn\u00ef";
        save.record(new KingTransportMeasurement(hostile, "hysteria2", "run\t1", NOW, NONE, 12.5, MB, 1_000_000_000L,
                3, 1, true, false, true, true, Boolean.TRUE, null));
        save.record(new KingTransportMeasurement(hostile, "hysteria2", "run2", NOW, TRANSPORT, Double.NaN, 1000L, 5000L,
                3, 0, false, true, false, false, Boolean.FALSE, Boolean.TRUE));
        save.save(file);
        check(!new File(file.getPath() + ".tmp").exists(), "no temp file left behind");
        KingEvidenceRepository loaded = KingEvidenceRepository.load(file);
        List<KingTransportMeasurement> back = loaded.window(hostile, "hysteria2", NOW);
        check(back.size() == 2 && back.get(0).runId.equals("run\t1") && back.get(0).dnsLeakPassed == Boolean.TRUE
                && back.get(0).ipLeakPassed == null && back.get(1).failure == TRANSPORT
                && back.get(1).ipLeakPassed == Boolean.TRUE && back.get(1).dnsLeakPassed == Boolean.FALSE
                && back.get(0).latencyMs == 12.5 && Double.isNaN(back.get(1).latencyMs), "round trip exact");
        check(loaded.skippedOnLoad() == 0, "clean file has no skipped lines");
        save.save(file);
        check(KingEvidenceRepository.load(file).runCount() == 2, "second save replaces, not duplicates");

        try (Writer w = new FileWriter(file, false)) {
            w.write("KING-EVIDENCE v1\n");
            w.write(loaded.window(hostile, "hysteria2", NOW).size() == 2 ? "garbage line\n" : "");
            w.write("zz\tx\tx\t1\tNONE\t1.0\t0\t0\t1\t0\t1\t0\t1\t0\t-\t-\n");
        }
        KingEvidenceRepository bad = KingEvidenceRepository.load(file);
        check(bad.runCount() == 0 && bad.skippedOnLoad() == 2, "malformed lines are skipped and counted");
        File missing = new File(dir, "king_evidence_missing_" + System.nanoTime() + ".txt");
        check(KingEvidenceRepository.load(missing).runCount() == 0, "missing file loads empty");
        File wrong = new File(dir, "king_evidence_wrong_" + System.nanoTime() + ".txt");
        try (Writer w = new FileWriter(wrong, false)) {
            w.write("NOT A KING FILE\n");
        }
        expectIae(() -> {
            try {
                KingEvidenceRepository.load(wrong);
            } catch (IOException e) {
                throw new IllegalArgumentException(e.getMessage());
            }
        }, "unknown format rejected");
        file.delete();
        wrong.delete();

        // Evaluator.
        List<KingTransportMeasurement> none = new ArrayList<>();
        KingEvidenceEvaluator.Result empty = KingEvidenceEvaluator.evaluate("c", "xray", none);
        check(empty.state == KingCapabilityState.State.DISCOVERED && !KingServerRanker.isUsable(empty.sample),
                "no evidence is discovered and unusable");

        expectIae(() -> KingEvidenceEvaluator.evaluate("c", "xray", list(
                plain("c", "xray", "1", NOW, 10), plain("d", "xray", "2", NOW, 10))), "mixed configurations rejected");
        expectIae(() -> KingEvidenceEvaluator.evaluate("c", "xray", list(
                plain("c", "sing_box", "1", NOW, 10))), "mixed cores rejected");

        KingEvidenceEvaluator.Result probeOnly = KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "p", NOW, 10, MB, 1_000_000_000L, 1, 0, false, Boolean.TRUE, Boolean.TRUE)));
        check(probeOnly.state == KingCapabilityState.State.PENDING_VERIFICATION, "socket probe never reaches VERIFIED");
        check(probeOnly.reason.contains("runtime"), "reason names the missing runtime evidence");
        check(KingServerRanker.isUsable(probeOnly.sample), "measured probe is usable for ranking only");

        KingEvidenceEvaluator.Result noDns = KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "n", NOW, 10, MB, 1_000_000_000L, 1, 0, true, null, Boolean.TRUE)));
        check(noDns.state == KingCapabilityState.State.PENDING_VERIFICATION && noDns.reason.contains("dns-leak"),
                "unchecked dns leak blocks VERIFIED");
        KingEvidenceEvaluator.Result noIp = KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "n", NOW, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.FALSE)));
        check(noIp.state == KingCapabilityState.State.PENDING_VERIFICATION && noIp.reason.contains("ip-leak"),
                "failed ip leak blocks VERIFIED");

        KingEvidenceEvaluator.Result verified = KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "v", NOW, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.TRUE)));
        check(verified.state == KingCapabilityState.State.VERIFIED && verified.reason.equals("verified"),
                "complete evidence through the real gate reaches VERIFIED");
        check(KingServerRanker.isUsable(verified.sample), "verified sample is usable");

        KingEvidenceEvaluator.Result transient_ = KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "t1", NOW - 10, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.TRUE),
                fail("c", "xray", "t2", NOW, TRANSPORT)));
        check(transient_.state == KingCapabilityState.State.TEMPORARILY_FAILED, "latest failure is transient");
        check(!KingServerRanker.isUsable(transient_.sample), "transient failure is not usable");

        KingEvidenceEvaluator.Result order = KingEvidenceEvaluator.evaluate("c", "xray", list(
                fail("c", "xray", "newer", NOW + 10, TRANSPORT),
                ok("c", "xray", "older", NOW, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.TRUE)));
        check(order.state == KingCapabilityState.State.TEMPORARILY_FAILED, "latest run decided by time, not list position");
        check(!KingEvidenceEvaluator.evaluate("c", "xray", list(
                ok("c", "xray", "x", NOW, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.TRUE))).state
                .equals(KingCapabilityState.State.REJECTED), "evaluator never produces REJECTED from evidence");

        // Integration: evidence flows into the real failover selection.
        KingEvidenceRepository world = new KingEvidenceRepository();
        world.record(ok("good", "xray", "g1", NOW, 10, MB, 1_000_000_000L, 1, 0, true, Boolean.TRUE, Boolean.TRUE));
        world.record(fail("bad", "xray", "b1", NOW, TRANSPORT));
        KingFailoverPlanner.Candidate first = KingFailoverPlanner.Candidate.create("unk", "", "h", "1", "xray");
        List<KingFailoverPlanner.Candidate> backups = Arrays.asList(
                KingFailoverPlanner.Candidate.createBackup("bad", "", "h", "1", "xray", "xray"),
                KingFailoverPlanner.Candidate.createBackup("good", "", "h", "1", "xray", "xray"));
        List<KingFailoverPlanner.Candidate> all = new ArrayList<>(backups);
        all.add(0, first);
        Map<String, KingCapabilityRanking.Entry> ev = KingEvidenceEvaluator.toSelectionEvidence(world, NOW, all);
        List<KingFailoverPlanner.Candidate> chosen = KingFailoverSelection.select(first, backups, ev);
        check(chosen.get(0).config.equals("good"), "verified backup chosen first from real evidence");
        check(chosen.size() == 3, "all non-rejected candidates kept");
        check(!ev.containsKey(KingFailoverSelection.keyOf(first)), "candidate with no runs has no evidence entry");

        KingEvidenceRepository staleOnly = new KingEvidenceRepository();
        staleOnly.record(ok("good", "xray", "g1", NOW - KingEvidencePolicy.TTL_MS - 1, 10, MB, 1_000_000_000L, 1, 0,
                true, Boolean.TRUE, Boolean.TRUE));
        List<KingFailoverPlanner.Candidate> plan = KingFailoverPlanner.plan(first, backups);
        List<KingFailoverPlanner.Candidate> stale = KingFailoverSelection.select(first, backups,
                KingEvidenceEvaluator.toSelectionEvidence(staleOnly, NOW, all));
        check(stale.size() == plan.size() && stale.get(0).config.equals(plan.get(0).config),
                "stale evidence falls back to planner order");

        int beforeEval = world.window("good", "xray", NOW).size();
        KingEvidenceEvaluator.evaluate("good", "xray", world.window("good", "xray", NOW));
        check(world.window("good", "xray", NOW).size() == beforeEval, "evaluation never mutates the repository");

        System.out.println("KingTransportEvidenceCheck OK: " + checks + " checks");
    }
}
