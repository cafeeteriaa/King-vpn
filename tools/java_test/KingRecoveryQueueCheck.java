package com.kingvpn.king_vpn;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/** Recovery queue behaviour: enqueue rules, backoff, retry budget, evidence gate, restart, cancellation, budgets. */
public final class KingRecoveryQueueCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final KingCapabilityState.Evidence FULL =
            new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);
    private static final KingCapabilityState.Evidence PARTIAL =
            new KingCapabilityState.Evidence(true, false, true, true, "tid", NOW);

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

    /** A resource that is TEMPORARILY_FAILED with one failure, so its retry is due at NOW + 4000 ms. */
    private static String tempFailed(KingResourceRegistry r, String host) {
        String id = r.add(uri(host), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(id, FULL, NOW), "fixture verified");
        check(r.recordTransientFailure(id, "T", NOW), "fixture transient failure");
        check("TEMPORARILY_FAILED".equals(r.view(id).state), "fixture state");
        return id;
    }

    private static KingStageBudget budget() {
        return new KingStageBudget();
    }

    private static KingRecoveryQueue.DrainResult drain(KingRecoveryQueue q, long at,
                                                       KingRecoveryQueue.Probe p, KingStageBudget b) {
        return q.drain(at, null, p, b);
    }

    private static KingRecoveryQueue.Probe always(KingRecoveryQueue.Attempt a) {
        return (id, now) -> a;
    }

    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("kingrq-check").toFile();
        try {
            run(dir);
        } finally {
            deleteTree(dir);
        }
        System.out.println("OK KingRecoveryQueueCheck " + checks + " checks");
    }

    private static void run(File dir) throws Exception {
        // ---- Stage budget accounting ----
        KingStageBudget sb = new KingStageBudget(10, 10, 10, 2);
        check(sb.tryCharge(KingStageBudget.Stage.RECOVERY, 2), "budget charge within limit");
        check(!sb.tryCharge(KingStageBudget.Stage.RECOVERY, 1), "budget refuses over limit");
        check(sb.used(KingStageBudget.Stage.RECOVERY) == 2 && sb.refusals(KingStageBudget.Stage.RECOVERY) == 1,
                "refused charge is not applied and is counted");
        check(sb.remaining(KingStageBudget.Stage.RECOVERY) == 0, "remaining after exhaustion");
        sb.resetUsage();
        check(sb.used(KingStageBudget.Stage.RECOVERY) == 0 && sb.refusals(KingStageBudget.Stage.RECOVERY) == 1,
                "reset clears usage and keeps refusal history");
        boolean rejected = false;
        try {
            new KingStageBudget(0, 1, 1, 1);
        } catch (IllegalArgumentException e) {
            rejected = true;
        }
        check(rejected, "zero stage limit rejected");

        // ---- Enqueue rules ----
        KingResourceRegistry r = new KingResourceRegistry();
        KingRecoveryQueue q = new KingRecoveryQueue(r, null, 3);
        check(q.enqueue(null, NOW) == KingRecoveryQueue.EnqueueStatus.UNKNOWN_RESOURCE, "null id is unknown");
        check(q.enqueue("not-an-id", NOW) == KingRecoveryQueue.EnqueueStatus.UNKNOWN_RESOURCE, "malformed id is unknown");
        check(q.enqueue("r-000000000000000000000000", NOW) == KingRecoveryQueue.EnqueueStatus.UNKNOWN_RESOURCE,
                "well-formed unknown id is unknown");
        String verified = r.add(uri("ok"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(verified, FULL, NOW), "verified fixture");
        check(q.enqueue(verified, NOW) == KingRecoveryQueue.EnqueueStatus.NOT_RECOVERABLE,
                "verified resource is not queued for recovery");

        String a = tempFailed(r, "a");
        check(q.enqueue(a, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "temp-failed resource enqueues");
        check(q.enqueue(a, NOW) == KingRecoveryQueue.EnqueueStatus.ALREADY_QUEUED, "second enqueue is idempotent");
        check(q.size() == 1, "idempotent enqueue keeps one item");
        check(q.get(a).nextAttemptAt == r.view(a).nextRetryAt, "item follows the registry retry time");

        // ---- Negative clocks are rejected before mutating queue or registry state ----
        String negativeTimeId = tempFailed(r, "negative-time");
        KingRecoveryQueue negativeTimeQueue = new KingRecoveryQueue(r, null, 3);
        check(negativeTimeQueue.enqueue(negativeTimeId, -1L) == KingRecoveryQueue.EnqueueStatus.INVALID_TIME
                        && negativeTimeQueue.size() == 0,
                "negative enqueue clock is rejected without adding an item");
        check(negativeTimeQueue.enqueue(negativeTimeId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "valid enqueue remains available after invalid time");
        int[] negativeTimeProbes = new int[1];
        KingRecoveryQueue.DrainResult negativeDrain = drain(negativeTimeQueue, -1L,
                (id, now) -> { negativeTimeProbes[0]++; return KingRecoveryQueue.Attempt.recovered(FULL); }, budget());
        check("INVALID_TIME".equals(negativeDrain.status) && negativeTimeProbes[0] == 0
                        && negativeTimeQueue.get(negativeTimeId).attempts == 0
                        && "TEMPORARILY_FAILED".equals(r.view(negativeTimeId).state),
                "negative drain clock is rejected without charging attempts or changing registry state");

        // ---- Backoff: nothing is probed before the due time ----
        int[] probes = new int[1];
        KingRecoveryQueue.Probe counting = (id, now) -> {
            probes[0]++;
            return KingRecoveryQueue.Attempt.failed("NET");
        };
        KingRecoveryQueue.DrainResult early = drain(q, NOW + 1, counting, budget());
        check(probes[0] == 0 && early.probed == 0, "item not probed before its due time");

        // ---- Success with complete evidence ----
        KingRecoveryQueue.DrainResult ok = drain(q, q.get(a).nextAttemptAt,
                always(KingRecoveryQueue.Attempt.recovered(FULL)), budget());
        check(ok.recovered == 1 && ok.probed == 1, "recovery with complete evidence counts as recovered");
        check("RECOVERED".equals(r.view(a).state), "registry records RECOVERED");
        check(q.get(a) == null, "completed item leaves the queue");
        check(q.evidence().get(q.evidence().size() - 1).testId.equals("tid"), "recovery evidence keeps the test id");
        check(q.evidenceFor(a).size() == 1
                        && q.evidenceFor(a).get(0).testId.equals("tid"),
                "resource-scoped recovery history returns only matching immutable records");
        check(q.evidenceFor("invalid-id").isEmpty() && q.evidenceFor(null).isEmpty(),
                "invalid resource identifiers return an empty recovery history");
        check(r.expire(FULL.observedAtMs + KingEvidencePolicy.TTL_MS) == 1
                        && "DEGRADED".equals(r.view(a).state),
                "recovery preserves the original evidence timestamp instead of refreshing stale measurements");

        // ---- Evidence gate: a recovery without complete evidence is a failure ----
        String b = tempFailed(r, "b");
        q.enqueue(b, NOW);
        KingRecoveryQueue.DrainResult noEv = drain(q, q.get(b).nextAttemptAt,
                always(KingRecoveryQueue.Attempt.recovered(PARTIAL)), budget());
        check(noEv.failed == 1 && noEv.recovered == 0, "incomplete evidence is not a recovery");
        check("TEMPORARILY_FAILED".equals(r.view(b).state), "incomplete evidence never reaches RECOVERED");
        check("EVIDENCE_INCOMPLETE".equals(q.get(b).reason) && q.get(b).attempts == 1,
                "incomplete evidence is recorded with its reason");
        check(q.get(b).nextAttemptAt >= r.view(b).nextRetryAt, "next attempt is not before the registry allows");

        // ---- Invalid: the only path to REJECTED ----
        String f = tempFailed(r, "f");
        q.enqueue(f, NOW);
        KingRecoveryQueue.DrainResult inv = drain(q, q.get(f).nextAttemptAt,
                always(KingRecoveryQueue.Attempt.invalid("BAD_CONFIG")), budget());
        check(inv.invalid == 1 && inv.dropped == 1, "invalid verdict is counted");
        check("REJECTED".equals(r.view(f).state), "explicit invalidity rejects");
        check(q.get(f) == null, "rejected item leaves the queue");
        check(q.enqueue(f, NOW) == KingRecoveryQueue.EnqueueStatus.NOT_RECOVERABLE, "rejected resource cannot re-enter");

        // ---- Transient errors never reject ----
        String g = tempFailed(r, "g");
        q.enqueue(g, NOW);
        KingRecoveryQueue.DrainResult thrown = drain(q, q.get(g).nextAttemptAt,
                (id, now) -> { throw new IllegalStateException("probe blew up"); }, budget());
        check(thrown.failed == 1 && thrown.invalid == 0, "probe exception counts as a failure");
        check(q.get(g) != null && "PROBE_EXCEPTION".equals(q.get(g).reason), "exception keeps the item queued");
        check(!"REJECTED".equals(r.view(g).state), "exception never rejects the resource");

        // ---- Registry state wins when it changes during a probe ----
        String g2 = tempFailed(r, "g2");
        KingRecoveryQueue qg2 = new KingRecoveryQueue(r, null, 3);
        check(qg2.enqueue(g2, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "concurrent-state fixture enqueued");
        KingRecoveryQueue.DrainResult raced = drain(qg2, qg2.get(g2).nextAttemptAt, (id, now) -> {
            check(r.markInvalid(id, "OWNER_INVALIDATED"), "registry can invalidate during probe");
            return KingRecoveryQueue.Attempt.failed("LATE_NETWORK_ERROR");
        }, budget());
        check(raced.probed == 1 && qg2.get(g2) == null && "REJECTED".equals(r.view(g2).state),
                "late probe failure cannot requeue a resource already rejected by the registry");

        KingRecoveryQueue qc = new KingRecoveryQueue(r, null, 3); // own queue: earlier items must not be probed here
        // ---- Retry budget: exhausted after maxAttempts, never probed again ----
        String c = tempFailed(r, "c");
        qc.enqueue(c, NOW);
        int[] cProbes = new int[1];
        KingRecoveryQueue.Probe cFail = (id, now) -> {
            cProbes[0]++;
            return KingRecoveryQueue.Attempt.failed("NET");
        };
        for (int i = 0; i < 3; i++) {
            KingRecoveryQueue.Item it = qc.get(c);
            check(it != null && it.status == KingRecoveryQueue.Status.QUEUED, "item queued before attempt " + (i + 1));
            drain(qc, it.nextAttemptAt, cFail, budget());
        }
        check(cProbes[0] == 3, "exactly maxAttempts probes");
        check(qc.get(c).status == KingRecoveryQueue.Status.EXHAUSTED, "retry budget exhausts the item");
        check(qc.get(c).reason.equals("RETRY_BUDGET_EXHAUSTED"), "exhaustion is recorded");
        KingRecoveryQueue.DrainResult after = drain(qc, Long.MAX_VALUE / 4, cFail, budget());
        check(cProbes[0] == 3 && after.probed == 0, "exhausted item is never probed again");
        check("TEMPORARILY_FAILED".equals(r.view(c).state), "exhaustion does not reject the resource");
        check(qc.enqueue(c, NOW) == KingRecoveryQueue.EnqueueStatus.EXHAUSTED, "exhausted item is not re-queued silently");
        check(r.markVerified(c, FULL, NOW + 1), "terminal reconciliation fixture becomes verified");
        KingRecoveryQueue.DrainResult cancelledReconcile = qc.drain(Long.MAX_VALUE / 4, () -> true,
                (id, now) -> { throw new AssertionError("cancelled reconciliation must not probe"); }, budget());
        check("CANCELLED".equals(cancelledReconcile.status)
                        && qc.get(c).status == KingRecoveryQueue.Status.EXHAUSTED,
                "cancelled drain does not reconcile or mutate exhausted queue entries");

        KingRecoveryQueue qh = new KingRecoveryQueue(r, null, 3);
        // ---- Cancellation between items ----
        String h1 = tempFailed(r, "h1");
        String h2 = tempFailed(r, "h2");
        qh.enqueue(h1, NOW);
        qh.enqueue(h2, NOW);
        int[] hProbes = new int[1];
        long dueH = Math.max(qh.get(h1).nextAttemptAt, qh.get(h2).nextAttemptAt);
        KingRecoveryQueue.DrainResult cancelled = qh.drain(dueH, () -> hProbes[0] >= 1,
                (id, now) -> {
                    hProbes[0]++;
                    return KingRecoveryQueue.Attempt.failed("NET");
                }, budget());
        check("CANCELLED".equals(cancelled.status) && hProbes[0] == 1, "cancellation stops the drain between items");
        int untouched = 0;
        for (KingRecoveryQueue.Item it : qh.snapshot()) {
            if (it.resourceId.equals(h1) || it.resourceId.equals(h2)) {
                if (it.attempts == 0 && it.status == KingRecoveryQueue.Status.QUEUED) untouched++;
            }
        }
        check(untouched == 1, "the item not reached stays queued with no attempt charged");
        check(qh.enqueue(h1, NOW) == KingRecoveryQueue.EnqueueStatus.ALREADY_QUEUED, "cancelled items stay queued");

        // A broken cancellation source is treated as cancellation before any recovery reservation or probe.
        String callbackId = tempFailed(r, "cancel-callback");
        KingRecoveryQueue callbackQueue = new KingRecoveryQueue(r, null, 3);
        check(callbackQueue.enqueue(callbackId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "callback failure fixture is queued");
        long callbackDue = callbackQueue.get(callbackId).nextAttemptAt;
        KingRecoveryQueue.DrainResult callbackRuntime = callbackQueue.drain(callbackDue,
                () -> { throw new IllegalStateException("cancel callback failed"); },
                (id, now) -> { throw new AssertionError("probe must not run"); }, budget());
        check("CANCELLED".equals(callbackRuntime.status) && callbackQueue.get(callbackId).attempts == 0,
                "runtime cancellation callback failure stops before charging an attempt");
        boolean fatalRecoveryCallbackPropagated = false;
        try {
            callbackQueue.drain(callbackDue, () -> { throw new LinkageError("fatal cancellation failure"); },
                    (id, now) -> { throw new AssertionError("probe must not run"); }, budget());
        } catch (LinkageError expected) {
            fatalRecoveryCallbackPropagated = true;
        }
        KingRecoveryQueue.DrainResult afterFatalCallback = callbackQueue.drain(callbackDue, null,
                (id, now) -> KingRecoveryQueue.Attempt.failed("AFTER_FATAL"), budget());
        check(fatalRecoveryCallbackPropagated && afterFatalCallback.probed == 1
                        && callbackQueue.get(callbackId).attempts == 1,
                "fatal JVM errors propagate and the recovery queue can be drained again");
        KingRecoveryQueue.DrainResult callbackError = callbackQueue.drain(callbackDue,
                () -> { throw new AssertionError("cancel callback error"); },
                (id, now) -> { throw new AssertionError("probe must not run"); }, budget());
        check("CANCELLED".equals(callbackError.status) && callbackQueue.get(callbackId).attempts == 0
                        && "TEMPORARILY_FAILED".equals(r.view(callbackId).state),
                "Error in cancellation callback also fails closed without changing recovery state");

        // ---- Work budget bounds one drain ----
        String k1 = tempFailed(r, "k1");
        String k2 = tempFailed(r, "k2");
        KingRecoveryQueue qb = new KingRecoveryQueue(r, null, 3);
        qb.enqueue(k1, NOW);
        qb.enqueue(k2, NOW);
        long dueK = Math.max(qb.get(k1).nextAttemptAt, qb.get(k2).nextAttemptAt);
        KingRecoveryQueue.DrainResult capped = drain(qb, dueK,
                always(KingRecoveryQueue.Attempt.failed("NET")), new KingStageBudget(10, 10, 10, 1));
        check("BUDGET_EXHAUSTED".equals(capped.status) && capped.probed == 1, "work budget stops the drain");
        check(!"RECOVERY_PENDING".equals(r.view(k1).state)
                        && !"RECOVERY_PENDING".equals(r.view(k2).state),
                "budget exhaustion never strands an unprobed resource in RECOVERY_PENDING");
        check(qb.get(k1).attempts + qb.get(k2).attempts == 1,
                "only the resource that actually reached a probe consumes an attempt");
        KingResourceRegistry abortRegistry = new KingResourceRegistry();
        String abortId = tempFailed(abortRegistry, "abort-recovery");
        check(abortRegistry.startRecovery(abortId, NOW + 100_000L),
                "recovery reservation rollback fixture enters pending");
        check(abortRegistry.abortRecoveryStart(abortId)
                        && "TEMPORARILY_FAILED".equals(abortRegistry.view(abortId).state),
                "aborting a non-durable recovery reservation restores retryable state");

        // ---- Reentrancy: a drain inside a probe is refused, and nothing deadlocks ----
        String m = tempFailed(r, "m");
        KingRecoveryQueue qr = new KingRecoveryQueue(r, null, 3);
        qr.enqueue(m, NOW);
        KingRecoveryQueue.DrainResult[] inner = new KingRecoveryQueue.DrainResult[1];
        KingRecoveryQueue.DrainResult outer = drain(qr, qr.get(m).nextAttemptAt, (id, now) -> {
            inner[0] = qr.drain(now, null, always(KingRecoveryQueue.Attempt.recovered(FULL)), budget());
            return KingRecoveryQueue.Attempt.recovered(FULL);
        }, budget());
        check(inner[0] != null && "BUSY".equals(inner[0].status), "drain inside a drain is refused as BUSY");
        check(outer.recovered == 1, "outer drain completes");

        // ---- Crash during a probe, then restart recovery ----
        KingResourceRegistry rc = new KingResourceRegistry();
        String n = tempFailed(rc, "n");
        File chk = new File(dir, "queue.chk");
        KingRecoveryQueue crashing = new KingRecoveryQueue(rc, chk, 3);
        crashing.enqueue(n, NOW);
        long dueN = crashing.get(n).nextAttemptAt;
        boolean crashed = false;
        try {
            drain(crashing, dueN, (id, now) -> { throw new Error("simulated crash"); }, budget());
        } catch (Error e) {
            crashed = true;
        }
        check(crashed, "simulated crash propagates");
        check("RECOVERY_PENDING".equals(rc.view(n).state), "crash leaves the registry in RECOVERY_PENDING");
        String saved = new String(Files.readAllBytes(chk.toPath()), StandardCharsets.UTF_8);
        check(saved.contains(n) && !saved.contains(UUID), "checkpoint holds ids and no config material");
        KingRecoveryQueue restarted = new KingRecoveryQueue(rc, chk, 3);
        check(restarted.size() == 1 && restarted.get(n).status == KingRecoveryQueue.Status.QUEUED,
                "restart restores the item as QUEUED");
        check(restarted.get(n).attempts == 1, "the attempt made before the crash is durable");
        KingRecoveryQueue.DrainResult resumed = drain(restarted, dueN,
                always(KingRecoveryQueue.Attempt.recovered(FULL)), budget());
        check(resumed.recovered == 1 && "RECOVERED".equals(rc.view(n).state),
                "restart recovery completes the stranded item");
        check(restarted.size() == 0 && resumed.checkpointSaved, "completed item is removed and the checkpoint is saved");

        // ---- A crash after reserving the final retry must not grant an extra probe ----
        KingResourceRegistry lastRegistry = new KingResourceRegistry();
        String lastId = tempFailed(lastRegistry, "last-crash");
        File lastCheckpoint = new File(dir, "last-attempt.chk");
        KingRecoveryQueue lastQueue = new KingRecoveryQueue(lastRegistry, lastCheckpoint, 1);
        check(lastQueue.enqueue(lastId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "last-attempt crash fixture enqueued");
        boolean lastCrash = false;
        try {
            drain(lastQueue, lastQueue.get(lastId).nextAttemptAt,
                    (id, now) -> { throw new Error("crash on final reserved attempt"); }, budget());
        } catch (Error e) {
            lastCrash = true;
        }
        check(lastCrash && lastQueue.get(lastId).attempts == 1,
                "final attempt reservation survives a crash");
        KingRecoveryQueue lastRestart = new KingRecoveryQueue(lastRegistry, lastCheckpoint, 1);
        int[] forbiddenProbe = new int[1];
        KingRecoveryQueue.DrainResult lastResume = drain(lastRestart, Long.MAX_VALUE,
                (id, now) -> { forbiddenProbe[0]++; return KingRecoveryQueue.Attempt.failed("NET"); }, budget());
        check(forbiddenProbe[0] == 0 && lastResume.exhausted == 1,
                "restart exhausts the consumed final attempt without probing again");
        check(lastRestart.get(lastId) != null
                        && lastRestart.get(lastId).status == KingRecoveryQueue.Status.EXHAUSTED,
                "crashed final attempt remains exhausted, never silently reset");
        check("TEMPORARILY_FAILED".equals(lastRegistry.view(lastId).state),
                "crashed final attempt returns registry from RECOVERY_PENDING to TEMPORARILY_FAILED");

        // A terminal registry verdict takes precedence over a stale exhausted queue checkpoint.
        String terminalId = tempFailed(lastRegistry, "terminal");
        File terminalCheckpoint = new File(dir, "terminal.chk");
        KingRecoveryQueue terminalQueue = new KingRecoveryQueue(lastRegistry, terminalCheckpoint, 1);
        check(terminalQueue.enqueue(terminalId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "terminal precedence fixture enqueued");
        check(terminalQueue.drain(terminalQueue.get(terminalId).nextAttemptAt, null,
                (id, now) -> KingRecoveryQueue.Attempt.failed("NET"), budget()).probed == 1,
                "terminal precedence fixture consumes its final attempt");
        check(lastRegistry.markInvalid(terminalId, "OWNER_INVALIDATED"),
                "registry can reject resource after final attempt reservation");
        KingRecoveryQueue terminalResume = new KingRecoveryQueue(lastRegistry, terminalCheckpoint, 1);
        KingRecoveryQueue.DrainResult terminalResult = drain(terminalResume, Long.MAX_VALUE,
                (id, now) -> { throw new AssertionError("terminal resource must not be probed"); }, budget());
        check(terminalResult.dropped == 1 && terminalResume.get(terminalId) == null,
                "restart drops terminal rejected resource instead of reporting retry exhaustion (dropped="
                        + terminalResult.dropped + ", item=" + terminalResume.get(terminalId)
                        + ", registry=" + lastRegistry.view(terminalId).state + ")");


        // ---- Registry exceptions during failure settlement remain retryable ----
        KingResourceRegistry flakyRegistry = new KingResourceRegistry();
        KingRecoveryQueue flakyQueue = new KingRecoveryQueue(flakyRegistry, null, 3, (KingCheckpointMac) null,
                (id, reason, nowMs) -> {
                throw new IllegalStateException("simulated registry storage fault");
        });
        String flakyId = tempFailed(flakyRegistry, "flaky-registry");
        check(flakyQueue.enqueue(flakyId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "registry-fault fixture enqueued");
        KingRecoveryQueue.DrainResult flakyResult = drain(flakyQueue, flakyQueue.get(flakyId).nextAttemptAt,
                always(KingRecoveryQueue.Attempt.failed("NETWORK")), budget());
        check(flakyResult.failed == 1 && "OK".equals(flakyResult.status),
                "registry exception is contained during failure settlement");
        check(flakyQueue.get(flakyId) != null
                        && flakyQueue.get(flakyId).status == KingRecoveryQueue.Status.QUEUED
                        && "REGISTRY_TRANSITION_FAILED".equals(flakyQueue.get(flakyId).reason),
                "registry exception leaves the item queued for reconciliation");

        // ---- Complete evidence must also be fresh at settlement time ----
        String staleId = tempFailed(r, "stale-evidence");
        KingRecoveryQueue staleEvidenceQueue = new KingRecoveryQueue(r, null, 3);
        check(staleEvidenceQueue.enqueue(staleId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "stale-evidence fixture enqueued");
        long staleDue = staleEvidenceQueue.get(staleId).nextAttemptAt;
        KingCapabilityState.Evidence staleEvidence =
                new KingCapabilityState.Evidence(true, true, true, true, "stale", NOW - KingEvidencePolicy.TTL_MS - 1L);
        KingRecoveryQueue.DrainResult staleEvidenceResult = drain(staleEvidenceQueue, staleDue,
                always(KingRecoveryQueue.Attempt.recovered(staleEvidence)), budget());
        check(staleEvidenceResult.failed == 1 && staleEvidenceResult.recovered == 0,
                "stale complete evidence is treated as a failed recovery");
        check("TEMPORARILY_FAILED".equals(r.view(staleId).state),
                "stale evidence never promotes the registry resource");

        String futureId = tempFailed(r, "future-evidence");
        KingRecoveryQueue futureEvidenceQueue = new KingRecoveryQueue(r, null, 3);
        check(futureEvidenceQueue.enqueue(futureId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "future-evidence fixture enqueued");
        long futureDue = futureEvidenceQueue.get(futureId).nextAttemptAt;
        KingCapabilityState.Evidence futureEvidence =
                new KingCapabilityState.Evidence(true, true, true, true, "future", futureDue + 1L);
        KingRecoveryQueue.DrainResult futureEvidenceResult = drain(futureEvidenceQueue, futureDue,
                always(KingRecoveryQueue.Attempt.recovered(futureEvidence)), budget());
        check(futureEvidenceResult.failed == 1 && futureEvidenceResult.recovered == 0,
                "future-dated evidence is treated as a failed recovery");
        check("TEMPORARILY_FAILED".equals(r.view(futureId).state),
                "future-dated evidence never promotes the registry resource");

        // ---- Corrupt checkpoint is refused, not guessed at ----
        File bad = new File(dir, "bad.chk");
        Files.write(bad.toPath(), "garbage\nnot a queue\n".getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue refused = new KingRecoveryQueue(rc, bad, 3);
        check(refused.checkpointRefused() && refused.size() == 0, "unreadable checkpoint leaves an empty queue");
        File oversized = new File(dir, "oversized.chk");
        byte[] oversizedBytes = new byte[KingRecoveryQueue.MAX_CHECKPOINT_BYTES + 1];
        Files.write(oversized.toPath(), oversizedBytes);
        KingRecoveryQueue oversizedRefused = new KingRecoveryQueue(rc, oversized, 3);
        check(oversizedRefused.checkpointRefused() && oversizedRefused.size() == 0,
                "oversized checkpoint is refused before parsing");


        // ---- Authenticated checkpoints are all-or-nothing after MAC verification ----
        byte[] authKey = new byte[32];
        java.util.Arrays.fill(authKey, (byte) 0x5A);
        File authenticatedMalformed = new File(dir, "authenticated-malformed.chk");
        String authenticatedBody = KingRecoveryQueue.HEADER_AUTH + "\n"
                + "r-aaaaaaaaaaaaaaaaaaaaaaaa\tQUEUED\t1\t12345\tNET\n"
                + "r-bbbbbbbbbbbbbbbbbbbbbbbb\tQUEUED\t-1\t23456\tNET\n";
        String authenticatedFile = authenticatedBody + "MAC\t"
                + KingRecoveryQueue.mac(authKey, authenticatedBody) + "\n";
        Files.write(authenticatedMalformed.toPath(), authenticatedFile.getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue authenticatedRefused =
                new KingRecoveryQueue(r, authenticatedMalformed, 3, authKey);
        check(authenticatedRefused.checkpointRefused() && authenticatedRefused.size() == 0,
                "authenticated checkpoint with an invalid row is refused atomically");

        // ---- Invalid UTF-8 is refused instead of replacement-decoded into checkpoint text ----
        File invalidUtf8 = new File(dir, "invalid-utf8.chk");
        byte[] invalidUtf8Bytes = (KingRecoveryQueue.HEADER + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] corruptUtf8 = new byte[invalidUtf8Bytes.length + 3];
        System.arraycopy(invalidUtf8Bytes, 0, corruptUtf8, 0, invalidUtf8Bytes.length);
        corruptUtf8[invalidUtf8Bytes.length] = (byte) 0xC3;
        corruptUtf8[invalidUtf8Bytes.length + 1] = (byte) 0x28;
        corruptUtf8[invalidUtf8Bytes.length + 2] = (byte) 0x0A;
        Files.write(invalidUtf8.toPath(), corruptUtf8);
        KingRecoveryQueue invalidUtf8Queue = new KingRecoveryQueue(r, invalidUtf8, 3);
        check(invalidUtf8Queue.checkpointRefused() && invalidUtf8Queue.size() == 0,
                "malformed UTF-8 checkpoint is refused without partial restoration");

        // ---- Invalid checkpoint rows cannot inject negative deadlines or replace an earlier identity ----
        File malformedRows = new File(dir, "malformed-rows.chk");
        String duplicateId = "r-aaaaaaaaaaaaaaaaaaaaaaaa";
        String malformedBody = KingRecoveryQueue.HEADER + "\n"
                + duplicateId + "\tQUEUED\t1\t12345\tNET\n"
                + duplicateId + "\tQUEUED\t2\t23456\tNET\n"
                + "r-bbbbbbbbbbbbbbbbbbbbbbbb\tQUEUED\t0\t-1\tNET\n";
        Files.write(malformedRows.toPath(), malformedBody.getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue malformedQueue = new KingRecoveryQueue(r, malformedRows, 3);
        check(malformedQueue.size() == 1 && malformedQueue.skippedOnLoad() == 2,
                "duplicate ids and negative retry deadlines are skipped");
        check(malformedQueue.get(duplicateId).attempts == 1
                        && malformedQueue.get(duplicateId).nextAttemptAt == 12345L,
                "first valid retry record is not overwritten by a duplicate");

        // ---- Checkpoint write failure is reported; memory state stays authoritative ----
        File unwritable = new File(new File(dir, "missing-dir"), "q.chk");
        KingRecoveryQueue memOnly = new KingRecoveryQueue(r, unwritable, 3);
        String p1 = tempFailed(r, "p1");
        check(memOnly.enqueue(p1, NOW) == KingRecoveryQueue.EnqueueStatus.STORAGE_FAILED,
                "enqueue refuses to acknowledge an item without durable storage");
        check(memOnly.checkpointFailed() && memOnly.size() == 0,
                "failed enqueue rolls back the in-memory item instead of creating a volatile recovery");


        // ---- A checkpoint with no explicit parent uses its absolute sibling path ----
        String relativeId = tempFailed(r, "relative-checkpoint");
        File relativeCheckpoint = new File(dir, "relative.chk");
        KingRecoveryQueue relativeQueue = new KingRecoveryQueue(r, relativeCheckpoint, 3);
        check(relativeQueue.enqueue(relativeId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED
                        && relativeCheckpoint.isFile(),
                "checkpoint is durably written beside a relative target");

        // ---- Interrupted atomic replacement restores the previous durable checkpoint ----
        KingResourceRegistry backupRegistry = new KingResourceRegistry();
        String backupId = tempFailed(backupRegistry, "backup-recovery");
        File backupTarget = new File(dir, "interrupted.chk");
        File backupFile = new File(backupTarget.getPath() + ".bak");
        String backupBody = KingRecoveryQueue.HEADER + "\n"
                + backupId + "\tQUEUED\t0\t" + backupRegistry.view(backupId).nextRetryAt + "\t\n";
        Files.write(backupFile.toPath(), backupBody.getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue backupRestored = new KingRecoveryQueue(backupRegistry, backupTarget, 3);
        check(backupTarget.isFile() && !backupFile.exists()
                        && backupRestored.get(backupId) != null
                        && backupRestored.get(backupId).attempts == 0,
                "restart restores the old checkpoint when replacement crashed after backup rename");

        // ---- Authenticated checkpoint backup is restored before HMAC verification ----
        KingResourceRegistry authenticatedBackupRegistry = new KingResourceRegistry();
        String authenticatedBackupId = tempFailed(authenticatedBackupRegistry, "authenticated-backup-recovery");
        File authenticatedBackupTarget = new File(dir, "authenticated-interrupted.chk");
        File authenticatedBackupFile = new File(authenticatedBackupTarget.getPath() + ".bak");
        byte[] authenticatedBackupKey = new byte[32];
        java.util.Arrays.fill(authenticatedBackupKey, (byte) 0x37);
        String authenticatedBackupBody = KingRecoveryQueue.HEADER_AUTH + "\n"
                + authenticatedBackupId + "\tQUEUED\t0\t"
                + authenticatedBackupRegistry.view(authenticatedBackupId).nextRetryAt + "\t\n";
        String authenticatedBackupCheckpoint = authenticatedBackupBody + "MAC\t"
                + KingRecoveryQueue.mac(authenticatedBackupKey, authenticatedBackupBody) + "\n";
        Files.write(authenticatedBackupFile.toPath(),
                authenticatedBackupCheckpoint.getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue authenticatedBackupRestored = new KingRecoveryQueue(
                authenticatedBackupRegistry, authenticatedBackupTarget, 3, authenticatedBackupKey);
        check(authenticatedBackupTarget.isFile() && !authenticatedBackupFile.exists()
                        && !authenticatedBackupRestored.checkpointRefused()
                        && authenticatedBackupRestored.get(authenticatedBackupId) != null,
                "authenticated backup is restored before strict HMAC checkpoint loading");

        // ---- Atomic replacement rejects cross-directory and missing staging files before touching target ----
        File protectedTarget = new File(dir, "protected.chk");
        Files.write(protectedTarget.toPath(), "preserve-me".getBytes(StandardCharsets.UTF_8));
        File absentStage = new File(dir, "does-not-exist.tmp");
        boolean missingStageRejected = false;
        try {
            KingAtomicFile.replace(absentStage, protectedTarget);
        } catch (java.io.IOException expected) {
            missingStageRejected = true;
        }
        check(missingStageRejected, "missing staged file is rejected");
        check("preserve-me".equals(new String(Files.readAllBytes(protectedTarget.toPath()), StandardCharsets.UTF_8)),
                "missing staged file cannot move or damage the existing target");
        File otherDir = new File(dir, "other");
        check(otherDir.mkdir(), "create second staging directory");
        File crossDirectoryStage = new File(otherDir, "cross.tmp");
        Files.write(crossDirectoryStage.toPath(), "cross".getBytes(StandardCharsets.UTF_8));
        boolean crossDirectoryRejected = false;
        try {
            KingAtomicFile.replace(crossDirectoryStage, protectedTarget);
        } catch (java.io.IOException expected) {
            crossDirectoryRejected = true;
        }
        check(crossDirectoryRejected, "cross-directory staging is rejected before replacement");
        check("preserve-me".equals(new String(Files.readAllBytes(protectedTarget.toPath()), StandardCharsets.UTF_8)),
                "cross-directory staging cannot damage the existing target");

        // ---- Atomic replacement uses independent staged files and preserves complete target contents ----
        File atomicTarget = new File(dir, "atomic-target.chk");
        File atomicStageA = File.createTempFile("king-", ".tmp", dir);
        File atomicStageB = File.createTempFile("king-", ".tmp", dir);
        check(!atomicStageA.equals(atomicStageB), "concurrent writers receive distinct staging paths");
        Files.write(atomicTarget.toPath(), "old-state".getBytes(StandardCharsets.UTF_8));
        Files.write(atomicStageA.toPath(), "new-state-a".getBytes(StandardCharsets.UTF_8));
        Files.write(atomicStageB.toPath(), "new-state-b".getBytes(StandardCharsets.UTF_8));
        KingAtomicFile.replace(atomicStageA, atomicTarget);
        check("new-state-a".equals(new String(Files.readAllBytes(atomicTarget.toPath()), StandardCharsets.UTF_8)),
                "atomic replacement installs a complete staged payload");
        KingAtomicFile.replace(atomicStageB, atomicTarget);
        check("new-state-b".equals(new String(Files.readAllBytes(atomicTarget.toPath()), StandardCharsets.UTF_8)),
                "a second independent writer cannot corrupt the first writer's staging bytes");

        // ---- Retry deadlines saturate at the maximum timestamp instead of wrapping ----
        String edgeId = tempFailed(r, "edge");
        KingRecoveryQueue edgeQueue = new KingRecoveryQueue(r, null, 3);
        check(edgeQueue.enqueue(edgeId, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED,
                "boundary retry fixture enqueued");
        KingRecoveryQueue.DrainResult edgeResult = drain(edgeQueue, Long.MAX_VALUE,
                always(KingRecoveryQueue.Attempt.failed("NET")), budget());
        check(edgeResult.failed == 1 && edgeQueue.get(edgeId) != null,
                "boundary retry remains queued after transient failure");
        check(edgeQueue.get(edgeId).nextAttemptAt == Long.MAX_VALUE
                        && r.view(edgeId).nextRetryAt == Long.MAX_VALUE,
                "queue and registry retry deadlines saturate");

        // ---- Sanitised reasons ----
        check(KingRecoveryQueue.sanitize("NET").equals("NET"), "codes pass through");
        check(KingRecoveryQueue.sanitize("INVALID:BAD_CONFIG").equals("INVALID:BAD_CONFIG"), "prefixed codes pass");
        check(KingRecoveryQueue.sanitize("a b\nc").equals("UNSPECIFIED"), "free text is never stored");
        check(KingRecoveryQueue.sanitize(null).equals("UNSPECIFIED"), "null reason becomes UNSPECIFIED");
        check(KingRecoveryQueue.sanitize("vless://SECRET@host/path?pw=x").equals("UNSPECIFIED"),
                "config-like text never reaches storage");
        check(KingRecoveryQueue.sanitize("X".repeat(200)).equals("UNSPECIFIED"), "over-long reasons are rejected");

        // ---- Storage failure: the budget must be durable, so a probe does not run when the attempt cannot be saved ----
        String s1 = tempFailed(r, "s1");
        KingRecoveryQueue noDisk = new KingRecoveryQueue(r, unwritable, 3);
        int[] s1Probes = new int[1];
        check(noDisk.enqueue(s1, NOW) == KingRecoveryQueue.EnqueueStatus.STORAGE_FAILED,
                "storage failure is surfaced at enqueue time");
        KingRecoveryQueue.DrainResult storage = drain(noDisk, NOW + 100_000L,
                (id, now) -> { s1Probes[0]++; return KingRecoveryQueue.Attempt.recovered(FULL); }, budget());
        check("OK".equals(storage.status) && s1Probes[0] == 0 && storage.probed == 0,
                "a non-durable item never reaches the recovery probe");
        check(!"RECOVERED".equals(r.view(s1).state), "no recovery happens without a durable enqueue");

        // ---- Resources that are not in a recovery state leave the queue, uncharged and unrejected ----
        String d1 = r.add(uri("d1"), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        File stale = new File(dir, "stale.chk");
        Files.write(stale.toPath(), (KingRecoveryQueue.HEADER + "\n" + d1 + "\tQUEUED\t0\t0\t\n")
                .getBytes(StandardCharsets.UTF_8));
        KingRecoveryQueue staleQ = new KingRecoveryQueue(r, stale, 3);
        String stateBeforeDrop = r.view(d1).state;
        KingStageBudget unbilled = budget();
        int[] d1Probes = new int[1];
        KingRecoveryQueue.DrainResult dropped = drain(staleQ, NOW,
                (id, now) -> { d1Probes[0]++; return KingRecoveryQueue.Attempt.recovered(FULL); }, unbilled);
        check(dropped.dropped == 1 && d1Probes[0] == 0 && staleQ.size() == 0,
                "a non-recovery resource leaves the queue without a probe");
        check(unbilled.used(KingStageBudget.Stage.RECOVERY) == 0, "skipped work is not charged to the budget");
        check(r.view(d1).state.equals(stateBeforeDrop), "dropping does not change the registry state");
    }

    private static void deleteTree(File f) {
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteTree(k);
        f.delete();
    }
}
