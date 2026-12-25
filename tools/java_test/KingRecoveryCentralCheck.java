package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Central recovery ownership, authenticated checkpoint (fail closed), stage budget on the pipeline and gate,
 * concurrency and storage failure. Pure Java: no Android types.
 */
public final class KingRecoveryCentralCheck {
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

    private static String tempFailed(KingResourceRegistry r, String host) {
        String id = r.add(uri(host), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(id, FULL, NOW), "fixture verified");
        check(r.recordTransientFailure(id, "T", NOW), "fixture transient failure");
        return id;
    }

    private static String verified(KingResourceRegistry r, String host) {
        String id = r.add(uri(host), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(id, FULL, NOW), "pipeline fixture verified");
        return id;
    }

    /** Three fresh passing runs for one config, the live measurement a verified candidate needs (session 25). */
    private static void fresh(KingEvidenceRepository ev, String cfg, String tag, long now) {
        for (int i = 0; i < 3; i++) {
            ev.record(new KingTransportMeasurement(cfg, "xray", tag + "-good-" + i, now - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        }
    }

    private static KingRecoveryQueue.Probe failing() {
        return (id, now) -> KingRecoveryQueue.Attempt.failed("NET");
    }

    private static KingRecoveryQueue.Probe recovering() {
        return (id, now) -> KingRecoveryQueue.Attempt.recovered(FULL);
    }

    private static byte[] freshKey() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return k;
    }

    private static String read(File f) throws IOException {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    private static void write(File f, String s) throws IOException {
        Files.write(f.toPath(), s.getBytes(StandardCharsets.UTF_8));
    }

    /** Creates a keyed checkpoint with one failed attempt for {@code id}. */
    private static void makeAttemptedCheckpoint(KingResourceRegistry r, String id, File chk, byte[] key) {
        KingRecoveryQueue q = new KingRecoveryQueue(r, chk, 3, key);
        check(q.enqueue(id, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "enqueue for checkpoint fixture");
        KingRecoveryQueue.DrainResult d = q.drain(q.get(id).nextAttemptAt, null, failing(), new KingStageBudget());
        check(d.probed == 1 && d.failed == 1, "one failed attempt recorded: " + d.status);
    }

    private static void singleOwner() {
        // Without a queue the legacy schedule works exactly as before.
        KingResourceRegistry legacy = new KingResourceRegistry();
        String a = tempFailed(legacy, "legacy");
        long due = legacy.view(a).nextRetryAt;
        List<String> moved = legacy.startDueRecoveries(due);
        check(moved.size() == 1 && moved.get(0).equals(a), "legacy schedule still moves due items without a queue");
        check(legacy.legacyScheduleRefusals() == 0L, "no refusal without a queue");

        // With a queue attached, the registry's own schedule is refused and counted; the item stays put.
        KingResourceRegistry owned = new KingResourceRegistry();
        String b = tempFailed(owned, "owned");
        long dueB = owned.view(b).nextRetryAt;
        KingRecoveryQueue q = new KingRecoveryQueue(owned, null, 3);
        check(q.enqueue(b, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "queue owns the item");
        check(owned.startDueRecoveries(dueB).isEmpty(), "second scheduler is refused once a queue owns recovery");
        check(owned.legacyScheduleRefusals() == 1L, "the refusal is counted");
        check("TEMPORARILY_FAILED".equals(owned.view(b).state), "refused schedule changes no state");

        // The queue still recovers its own item through the single owner.
        KingRecoveryQueue.DrainResult d = q.drain(dueB, null, recovering(), new KingStageBudget());
        check(d.recovered == 1 && "RECOVERED".equals(owned.view(b).state), "queue completes recovery");

        // Ownership is shared by every queue on the registry, so a second scheduler cannot be made by opening one.
        KingRecoveryQueue second = new KingRecoveryQueue(owned, null, 3);
        check(second.size() == 0, "a second queue starts empty");
        check(owned.startDueRecoveries(dueB).isEmpty(), "still refused after a second queue opens");
    }

    private static void authenticatedCheckpoint(File dir) throws Exception {
        byte[] key = freshKey();
        File chk = new File(dir, "auth.chk");
        KingResourceRegistry r = new KingResourceRegistry();
        String id = tempFailed(r, "auth");
        makeAttemptedCheckpoint(r, id, chk, key);
        String saved = read(chk);
        check(saved.startsWith(KingRecoveryQueue.HEADER_AUTH + "\n") && saved.contains("\nMAC\t"),
                "keyed checkpoint is authenticated (v2 with MAC line)");
        check(!saved.contains(uri("auth")) && !saved.contains(UUID), "checkpoint holds ids only, no config material");

        // Restart with the same key keeps the attempt count: the budget survives restarts.
        KingRecoveryQueue back = new KingRecoveryQueue(r, chk, 3, key);
        check(!back.checkpointRefused() && back.size() == 1 && back.get(id).attempts == 1,
                "valid keyed checkpoint restores with the attempt count");

        // Tampering: resetting attempts to zero must be detected and refused, never silently accepted.
        String tampered = read(chk).replace("\tQUEUED\t1\t", "\tQUEUED\t0\t");
        check(!tampered.equals(read(chk)), "tamper fixture changed the file");
        write(chk, tampered);
        long beforeState = 0;
        String stateBefore = r.view(id).state;
        KingRecoveryQueue tamperedQ = new KingRecoveryQueue(r, chk, 3, key);
        check(tamperedQ.checkpointRefused(), "tampered checkpoint is refused");
        check(tamperedQ.size() == 0, "tampered checkpoint restores nothing");
        check(tamperedQ.enqueue(id, NOW) == KingRecoveryQueue.EnqueueStatus.CHECKPOINT_REFUSED,
                "fail closed: enqueue refused, the retry budget is not reset");
        int[] probes = new int[1];
        KingRecoveryQueue.DrainResult refusedDrain = tamperedQ.drain(NOW, null,
                (i, n) -> { probes[0]++; return KingRecoveryQueue.Attempt.recovered(FULL); }, new KingStageBudget());
        check("CHECKPOINT_REFUSED".equals(refusedDrain.status) && probes[0] == 0 && refusedDrain.probed == 0,
                "fail closed: drain runs no probe");
        check(stateBefore.equals(r.view(id).state), "refusal changes no registry state");
        check(read(chk).equals(tampered), "refused checkpoint is left untouched for inspection");

        // A different key cannot verify the checkpoint.
        File chk2 = new File(dir, "wrongkey.chk");
        KingResourceRegistry r2 = new KingResourceRegistry();
        String id2 = tempFailed(r2, "wrongkey");
        makeAttemptedCheckpoint(r2, id2, chk2, key);
        KingRecoveryQueue wrong = new KingRecoveryQueue(r2, chk2, 3, freshKey());
        check(wrong.checkpointRefused() && wrong.size() == 0, "wrong key is refused");

        // Trailing data after the MAC line must be refused.
        File chk3 = new File(dir, "trail.chk");
        KingResourceRegistry r3 = new KingResourceRegistry();
        String id3 = tempFailed(r3, "trail");
        makeAttemptedCheckpoint(r3, id3, chk3, key);
        write(chk3, read(chk3) + "EXTRA\n");
        check(new KingRecoveryQueue(r3, chk3, 3, key).checkpointRefused(), "data appended after the MAC is refused");

        // An unsigned legacy checkpoint must not be accepted in keyed mode.
        File legacyFile = new File(dir, "legacy.chk");
        KingResourceRegistry r4 = new KingResourceRegistry();
        String id4 = tempFailed(r4, "legacy-file");
        write(legacyFile, KingRecoveryQueue.HEADER + "\n" + id4 + "\tQUEUED\t0\t0\t\n");
        KingRecoveryQueue unsigned = new KingRecoveryQueue(r4, legacyFile, 3, key);
        check(unsigned.checkpointRefused() && unsigned.size() == 0, "unsigned checkpoint is refused in keyed mode");

        // A keyed checkpoint is not accepted by an unkeyed queue (the legacy path cannot verify it).
        KingRecoveryQueue unkeyed = new KingRecoveryQueue(r, chk, 3);
        check(unkeyed.checkpointRefused(), "keyed checkpoint is refused by the unkeyed path");

        // Keys shorter than the minimum are rejected at construction.
        boolean shortRejected = false;
        try {
            new KingRecoveryQueue(new KingResourceRegistry(), null, 3, new byte[16]);
        } catch (IllegalArgumentException ex) {
            shortRejected = true;
        }
        check(shortRejected, "short checkpoint key is rejected");
    }

    private static void atomicBackupArchive(File dir) throws IOException {
        File target = new File(dir, "atomic-state.chk");
        File backup = new File(target.getPath() + ".bak");
        write(target, "current-state");
        write(backup, "previous-state");
        KingAtomicFile.recoverBackup(target);
        check("current-state".equals(read(target)), "backup archival never replaces a committed target");
        check(!backup.exists(), "stale backup is retired after archival");
        File[] firstArchives = dir.listFiles((d, name) -> name.startsWith("atomic-state.chk.bak.recovered."));
        check(firstArchives != null && firstArchives.length == 1
                        && "previous-state".equals(read(firstArchives[0])),
                "stale backup content is preserved in a unique archive");

        write(backup, "second-previous-state");
        KingAtomicFile.recoverBackup(target);
        File[] archives = dir.listFiles((d, name) -> name.startsWith("atomic-state.chk.bak.recovered."));
        check(archives != null && archives.length == 2,
                "successive backup recoveries never overwrite an earlier archive");
        boolean preserved = false;
        if (archives != null) {
            for (File archive : archives) {
                if ("second-previous-state".equals(read(archive))) preserved = true;
            }
        }
        check(preserved, "second stale backup is independently preserved");
    }

    private static void storageFailure() throws IOException {
        File parent = Files.createTempDirectory("king-recovery-storage").toFile();
        File checkpoint = new File(parent, "q.chk");
        KingResourceRegistry r = new KingResourceRegistry();
        String id = tempFailed(r, "storage");
        KingRecoveryQueue q = new KingRecoveryQueue(r, checkpoint, 3, freshKey());
        check(q.enqueue(id, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "keyed queue persists its initial item");
        long due = q.get(id).nextAttemptAt;

        // Force the next checkpoint reservation to fail after the initial durable enqueue.
        if (!checkpoint.delete() || !parent.delete()) throw new IOException("unable to prepare storage-failure fixture");
        Files.write(parent.toPath(), new byte[] {1});
        int[] probes = new int[1];
        KingRecoveryQueue.DrainResult d = q.drain(due, null,
                (i, n) -> { probes[0]++; return KingRecoveryQueue.Attempt.recovered(FULL); }, new KingStageBudget());
        check("STORAGE_FAILED".equals(d.status) && probes[0] == 0,
                "keyed storage failure refuses the attempt reservation before probing");
        check("TEMPORARILY_FAILED".equals(r.view(id).state)
                        && q.get(id) != null && q.get(id).attempts == 0,
                "failed durable reservation rolls registry and queue state back");
        parent.delete();
    }

    private static void concurrency(File dir) throws Exception {
        KingResourceRegistry r = new KingResourceRegistry();
        String a = tempFailed(r, "conc-a");
        KingRecoveryQueue q = new KingRecoveryQueue(r, new File(dir, "conc.chk"), 3, freshKey());
        q.enqueue(a, NOW);
        long due = q.get(a).nextAttemptAt;
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        int[] probes = new int[1];
        KingRecoveryQueue.DrainResult[] first = new KingRecoveryQueue.DrainResult[1];
        Thread t = new Thread(() -> {
            first[0] = q.drain(due, null, (i, n) -> {
                probes[0]++;
                entered.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
                return KingRecoveryQueue.Attempt.failed("NET");
            }, new KingStageBudget());
        });
        t.start();
        check(entered.await(5, TimeUnit.SECONDS), "first drain reached its probe");
        KingRecoveryQueue.DrainResult second = q.drain(due, null, recovering(), new KingStageBudget());
        check("BUSY".equals(second.status) && second.probed == 0, "concurrent drain is refused as BUSY");
        release.countDown();
        t.join(10_000);
        check(!t.isAlive() && first[0] != null && probes[0] == 1, "exactly one probe ran under concurrency");
    }

    private static void pipelineBudget() {
        KingResourceRegistry r = new KingResourceRegistry();
        verified(r, "p1");
        verified(r, "p2");
        verified(r, "p3");
        KingEvidenceRepository ev = new KingEvidenceRepository();

        // Candidate ceiling of 1 stops the run; the exhausted result is not cached.
        KingSelectionPipeline p = new KingSelectionPipeline(r, ev);
        KingSelectionPipeline.Result stopped = p.run("xray", 10, NOW, null,
                new KingStageBudget(5_000, 1, 20_000, 50));
        check("BUDGET_EXHAUSTED".equals(stopped.status), "candidate ceiling stops the pipeline: " + stopped.status);
        KingSelectionPipeline.Result legacy = p.run("xray", 10, NOW, null);
        check("OK".equals(legacy.status) && legacy.ordered.size() == 3 && !legacy.fromCache,
                "budget exhaustion is not cached: the next run computes all three candidates");

        // Scan ceiling of 1 with batches of 1 stops at the second batch.
        KingSelectionPipeline scan = new KingSelectionPipeline(r, ev);
        KingSelectionPipeline.Result scanned = scan.run("xray", 1, NOW, null,
                new KingStageBudget(1, 1_000, 20_000, 50));
        check("BUDGET_EXHAUSTED".equals(scanned.status), "scan ceiling stops the pipeline: " + scanned.status);

        // A generous budget changes nothing.
        KingSelectionPipeline roomy = new KingSelectionPipeline(r, ev);
        KingSelectionPipeline.Result full = roomy.run("xray", 10, NOW, null, new KingStageBudget());
        check("OK".equals(full.status) && full.ordered.size() == 3, "budget with room gives the legacy result");
    }

    private static void gate() {
        KingResourceRegistry r = new KingResourceRegistry();
        String g1 = verified(r, "g1");
        verified(r, "g2");
        KingEvidenceRepository ev = new KingEvidenceRepository();
        fresh(ev, uri("g1"), "g1", NOW);
        fresh(ev, uri("g2"), "g2", NOW);
        List<KingFailoverPlanner.Candidate> legacyOrder = new ArrayList<>();
        legacyOrder.add(KingFailoverPlanner.Candidate.create("legacy-x", "x", "x.legacy", "443", "xray"));

        // Flag off: legacy object, pipeline untouched, even with a budget.
        KingSelectionGate off = new KingSelectionGate(new KingSelectionPipeline(r, ev), ev, false);
        KingSelectionGate.Decision d0 = off.choose("xray", 10, NOW, null, legacyOrder,
                new KingStageBudget(5_000, 1, 20_000, 50));
        check(d0.source == KingSelectionGate.Source.LEGACY_FLAG_OFF && d0.order == legacyOrder,
                "flag off returns the legacy order unchanged");

        // Flag on with an exhausted candidate budget: legacy order, reason recorded.
        KingSelectionGate on = new KingSelectionGate(new KingSelectionPipeline(r, ev), ev, true);
        KingSelectionGate.Decision d1 = on.choose("xray", 10, NOW, null, legacyOrder,
                new KingStageBudget(5_000, 1, 20_000, 50));
        check(d1.source == KingSelectionGate.Source.LEGACY_FALLBACK && "BUDGET_EXHAUSTED".equals(d1.reason)
                && d1.order == legacyOrder, "budget exhaustion falls back to legacy with its reason");

        // Flag on with room: the pipeline order is used and only verified candidates remain.
        KingSelectionGate.Decision d2 = on.choose("xray", 10, NOW, null, legacyOrder, new KingStageBudget());
        check(d2.source == KingSelectionGate.Source.PIPELINE && d2.order.size() == 2,
                "flag on with room uses the pipeline order (regression)");
        check(g1 != null, "fixture present");
    }

    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("king-central-check").toFile();
        try {
            singleOwner();
            authenticatedCheckpoint(dir);
            atomicBackupArchive(dir);
            storageFailure();
            concurrency(dir);
            pipelineBudget();
            gate();
        } finally {
            File[] kids = dir.listFiles();
            if (kids != null) for (File f : kids) f.delete();
            dir.delete();
        }
        System.out.println("OK KingRecoveryCentralCheck " + checks + " checks");
    }
}
