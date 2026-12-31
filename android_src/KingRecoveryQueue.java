package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Recovery queue for temporarily failed resources (subsystem D).
 *
 * Operational rules:
 * - It owns recovery scheduling for the resources it holds. Each item is attempted only when its own backoff
 *   time has passed, and only through {@link KingResourceRegistry#startRecovery}.
 * - Retry budget: an item that fails {@code maxAttempts} times becomes EXHAUSTED and is never attempted again by
 *   this queue. The registry keeps it TEMPORARILY_FAILED, which is not selectable. Nothing is rejected for this.
 * - Only explicit invalidity makes an item REJECTED (through {@link KingResourceRegistry#markInvalid}).
 *   Probe errors, exceptions and storage errors are counted as failures and never reject a resource.
 * - Recovered means RECOVERED, and only with complete {@link KingCapabilityState.Evidence}. This queue never sets
 *   VERIFIED and never makes a candidate selectable on its own: ranking still requires transport evidence.
 * - Idempotent: enqueueing an item twice is a no-op, and a drain never probes the same item concurrently.
 * - Restart recovery: the checkpoint file holds ids, statuses, attempt counts and due times, never configs or
 *   addresses. Items that were in flight at a crash are restored as QUEUED and probed again, so a crash never
 *   leaves a resource stranded in RECOVERY_PENDING. An unreadable checkpoint is refused and the queue starts empty.
 * - Checkpoints are written atomically (temp file, sync, rename). Each attempt is written to the checkpoint before
 *   its probe runs, so the retry budget survives a hard kill. If that write fails, the probe does not run.
 *   Nothing falls back to another storage format.
 * - Checkpoints contain only ids, codes, counts and times, never configs, addresses or secrets. The legacy v1 format
 *   is unauthenticated; deployments that need tamper resistance must provide a Keystore-backed MAC key, which writes
 *   v2 HMAC-SHA256 checkpoints and refuses unsigned or unverifiable files.
 * - Known limits: EXHAUSTED items stay in the queue until a restart, so at MAX_ITEMS exhausted items the queue reports
 *   FULL. The registry's own startDueRecoveries is a separate schedule the queue does not control; it must not be
 *   called on a registry that a live queue is using.
 * - Bounded everywhere: at most {@link #MAX_ITEMS} items, {@link #MAX_EVIDENCE} evidence records, and a work budget
 *   per drain taken from a {@link KingStageBudget}.
 * - Cancellation is honoured between items. An item that has entered RECOVERY_PENDING always gets its attempt, so
 *   a cancelled drain never strands a registry state.
 *
 * Lock order: this queue's monitor is taken before the registry's monitor. The registry never calls the queue.
 * Probes run without holding the queue monitor.
 */
public final class KingRecoveryQueue {

    public static final int MAX_ITEMS = 1000;
    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final int MAX_ATTEMPTS_CEILING = 20;
    public static final int MAX_EVIDENCE = 200;
    /** Maximum serialized size for 1,000 bounded queue records plus the format header and MAC. */
    public static final int MAX_CHECKPOINT_BYTES = 256 * 1024;
    static final String HEADER = "KING-RECOVERY-QUEUE v1";
    /** Header of an authenticated checkpoint (HMAC-SHA256 over every line before the trailing MAC line). */
    static final String HEADER_AUTH = "KING-RECOVERY-QUEUE v2";
    static final int MIN_KEY_BYTES = 32;
    private static final String MAC_PREFIX = "MAC\t";
    private static final Pattern ID = Pattern.compile("r-[0-9a-f]{24}");
    private static final Pattern REASON = Pattern.compile("[A-Z0-9_:]{1,64}");

    public enum Status { QUEUED, EXHAUSTED, DONE, DROPPED }

    public enum EnqueueStatus { ENQUEUED, ALREADY_QUEUED, EXHAUSTED, NOT_RECOVERABLE, UNKNOWN_RESOURCE, INVALID_TIME, FULL, CHECKPOINT_REFUSED, STORAGE_FAILED }

    public enum Outcome { RECOVERED, FAILED, INVALID }

    /** Performs one recovery probe for a resource. Implementations must not throw for ordinary failures. */
    public interface Probe {
        Attempt attempt(String resourceId, long nowMs);
    }

    interface FailureRecorder {
        boolean recoveryFailed(String resourceId, String reason, long nowMs);
    }

    public static final class Attempt {
        public final Outcome outcome;
        public final String reason;
        public final KingCapabilityState.Evidence evidence;

        private Attempt(Outcome outcome, String reason, KingCapabilityState.Evidence evidence) {
            this.outcome = outcome;
            this.reason = sanitize(reason);
            this.evidence = evidence;
        }

        public static Attempt recovered(KingCapabilityState.Evidence evidence) {
            return new Attempt(Outcome.RECOVERED, "RECOVERED", evidence);
        }

        public static Attempt failed(String reason) {
            return new Attempt(Outcome.FAILED, reason, null);
        }

        public static Attempt invalid(String reason) {
            return new Attempt(Outcome.INVALID, reason, null);
        }
    }

    /** Immutable view of one queued item. */
    public static final class Item {
        public final String resourceId;
        public final Status status;
        public final int attempts;
        public final long nextAttemptAt;
        public final String reason;

        Item(String resourceId, Status status, int attempts, long nextAttemptAt, String reason) {
            this.resourceId = resourceId;
            this.status = status;
            this.attempts = attempts;
            this.nextAttemptAt = nextAttemptAt;
            this.reason = reason;
        }
    }

    /** One line of recovery evidence: what was attempted, when, and what came of it. */
    public static final class Record {
        public final String resourceId;
        public final int attempt;
        public final Outcome outcome;
        public final String reason;
        public final long atMs;
        public final String testId;

        Record(String resourceId, int attempt, Outcome outcome, String reason, long atMs, String testId) {
            this.resourceId = resourceId;
            this.attempt = attempt;
            this.outcome = outcome;
            this.reason = reason;
            this.atMs = atMs;
            this.testId = testId;
        }
    }

    public static final class DrainResult {
        /** OK, CANCELLED, BUDGET_EXHAUSTED, BUSY, STORAGE_FAILED or CHECKPOINT_REFUSED. */
        public final String status;
        public final int probed;
        public final int recovered;
        public final int failed;
        public final int invalid;
        public final int exhausted;
        public final int dropped;
        public final int skipped;
        public final boolean checkpointSaved;

        DrainResult(String status, int probed, int recovered, int failed, int invalid, int exhausted,
                    int dropped, int skipped, boolean checkpointSaved) {
            this.status = status;
            this.probed = probed;
            this.recovered = recovered;
            this.failed = failed;
            this.invalid = invalid;
            this.exhausted = exhausted;
            this.dropped = dropped;
            this.skipped = skipped;
            this.checkpointSaved = checkpointSaved;
        }
    }

    private static final class Entry {
        final String id;
        Status status = Status.QUEUED;
        int attempts;
        long nextAttemptAt;
        String reason = "";

        Entry(String id) {
            this.id = id;
        }
    }

    private final KingResourceRegistry registry;
    private final File checkpoint;
    private final int maxAttempts;
    private final KingCheckpointMac mac;
    private final FailureRecorder failureRecorder;
    private final Map<String, Entry> items = new TreeMap<>();
    private final ArrayDeque<Record> evidence = new ArrayDeque<>();
    private boolean draining = false;
    private boolean checkpointFailed = false;
    private boolean checkpointRefused = false;
    private int skippedOnLoad = 0;

    /**
     * Opens the queue. {@code checkpoint} may be null for a memory-only queue. An existing checkpoint is loaded
     * here; a missing one means an empty queue.
     */
    public KingRecoveryQueue(KingResourceRegistry registry, File checkpoint, int maxAttempts) {
        this(registry, checkpoint, maxAttempts, (byte[]) null);
    }

    /**
     * Opens the queue with an optional checkpoint key. With a key the checkpoint is written as HMAC-SHA256
     * authenticated (v2), and any load that does not verify is refused: the queue then accepts no enqueue or drain
     * until the checkpoint is removed by its owner, so a tampered file cannot reset the retry budget. Without a key the
     * v1 format is used exactly as before. The key must come from secure storage (Android Keystore on device); it is
     * never written to the checkpoint and must never be a constant in source.
     */
    public KingRecoveryQueue(KingResourceRegistry registry, File checkpoint, int maxAttempts, byte[] macKey) {
        this(registry, checkpoint, maxAttempts,
                macKey == null ? (KingCheckpointMac) null : new KingHmacCheckpointMac(macKey));
    }

    /**
     * Opens the queue with an authenticator for the checkpoint. With one, the checkpoint is written as authenticated
     * (v2) and any load that does not verify is refused. If the authenticator cannot produce a tag at open (key
     * unavailable, Keystore revoked), the queue is refused outright: it restores nothing, accepts no work and never
     * falls back to an unauthenticated checkpoint. The existing file is left untouched in that case.
     */
    public KingRecoveryQueue(KingResourceRegistry registry, File checkpoint, int maxAttempts, KingCheckpointMac mac) {
        this(registry, checkpoint, maxAttempts, mac, null);
    }

    KingRecoveryQueue(KingResourceRegistry registry, File checkpoint, int maxAttempts, KingCheckpointMac mac,
                      FailureRecorder failureRecorder) {
        if (registry == null) throw new IllegalArgumentException("registry is required");
        if (maxAttempts < 1 || maxAttempts > MAX_ATTEMPTS_CEILING) {
            throw new IllegalArgumentException("retry budget 1.." + MAX_ATTEMPTS_CEILING);
        }
        this.registry = registry;
        this.checkpoint = checkpoint;
        this.maxAttempts = maxAttempts;
        this.mac = mac;
        this.failureRecorder = failureRecorder == null ? registry::recoveryFailed : failureRecorder;
        // Ownership: from here on this queue is the only scheduler of recoveries on this registry.
        registry.attachRecoveryQueue();
        if (mac != null) {
            try {
                mac.tag("probe");
            } catch (KingStorageException | RuntimeException ex) {
                checkpointRefused = true;
                return;
            }
        }
        if (checkpoint != null) {
            // Complete an interrupted fallback replacement before deciding whether the queue is empty.
            // In particular, a crash after target -> .bak must restore the previous durable retry budget.
            try {
                KingAtomicFile.recoverBackup(checkpoint);
            } catch (IOException | RuntimeException ex) {
                checkpointRefused = true;
                return;
            }
            if (checkpoint.exists()) load(checkpoint);
        }
    }

    public KingRecoveryQueue(KingResourceRegistry registry, File checkpoint) {
        this(registry, checkpoint, DEFAULT_MAX_ATTEMPTS);
    }

    /** Adds a temporarily failed resource. Idempotent for items already queued. */
    public synchronized EnqueueStatus enqueue(String resourceId, long nowMs) {
        if (checkpointRefused) return EnqueueStatus.CHECKPOINT_REFUSED;
        if (nowMs < 0L) return EnqueueStatus.INVALID_TIME;
        if (resourceId == null || !ID.matcher(resourceId).matches()) return EnqueueStatus.UNKNOWN_RESOURCE;
        Entry existing = items.get(resourceId);
        if (existing != null) {
            if (existing.status == Status.EXHAUSTED) return EnqueueStatus.EXHAUSTED;
            return EnqueueStatus.ALREADY_QUEUED;
        }
        KingResourceRegistry.View view = registry.view(resourceId);
        if (view == null) return EnqueueStatus.UNKNOWN_RESOURCE;
        if (!"TEMPORARILY_FAILED".equals(view.state) && !"RECOVERY_PENDING".equals(view.state)) {
            return EnqueueStatus.NOT_RECOVERABLE;
        }
        if (items.size() >= MAX_ITEMS) return EnqueueStatus.FULL;
        Entry e = new Entry(resourceId);
        e.nextAttemptAt = Math.max(nowMs, view.nextRetryAt);
        items.put(resourceId, e);
        if (!checkpointLocked()) {
            // Do not acknowledge an item that cannot survive process death. Restore the exact prior queue state;
            // a later enqueue/drain may retry after storage becomes available.
            items.remove(resourceId);
            checkpointLocked();
            return EnqueueStatus.STORAGE_FAILED;
        }
        return EnqueueStatus.ENQUEUED;
    }

    /**
     * Attempts every item that is due at {@code nowMs}, in due-time order, until the work budget or the
     * cancellation stops the drain. A drain already running on this queue returns BUSY.
     */
    public DrainResult drain(long nowMs, KingSelectionPipeline.Cancellation cancel, Probe probe,
                             KingStageBudget budget) {
        if (probe == null || budget == null) throw new IllegalArgumentException("probe and budget are required");
        if (nowMs < 0L) return new DrainResult("INVALID_TIME", 0, 0, 0, 0, 0, 0, 0, true);
        List<String> due = new ArrayList<>();
        List<String> exhaustedIds = new ArrayList<>();
        synchronized (this) {
            if (draining) return new DrainResult("BUSY", 0, 0, 0, 0, 0, 0, 0, true);
            if (checkpointRefused) return new DrainResult("CHECKPOINT_REFUSED", 0, 0, 0, 0, 0, 0, 0, false);
            draining = true;
            List<Entry> ready = new ArrayList<>();
            for (Entry e : items.values()) {
                if (e.status == Status.QUEUED && e.nextAttemptAt <= nowMs) ready.add(e);
                else if (e.status == Status.EXHAUSTED) exhaustedIds.add(e.id);
            }
            Collections.sort(ready, new Comparator<Entry>() {
                @Override
                public int compare(Entry a, Entry b) {
                    int c = Long.compare(a.nextAttemptAt, b.nextAttemptAt);
                    return c != 0 ? c : a.id.compareTo(b.id);
                }
            });
            for (Entry e : ready) due.add(e.id);
        }

        String status = "OK";
        int probed = 0, recovered = 0, failed = 0, invalid = 0, exhausted = 0, dropped = 0, skipped = 0;
        boolean saved = false;
        try {
            // Cancellation is checked before even terminal reconciliation: a cancelled drain
            // must not mutate persisted queue state as a side effect of housekeeping.
            if (isCancelled(cancel)) status = "CANCELLED";
            // Exhausted items are never probed again. Reconcile only terminal registry
            // outcomes so stale checkpoints do not retain already rejected resources.
            if (!"CANCELLED".equals(status)) for (String id : exhaustedIds) {
                if (isCancelled(cancel)) {
                    status = "CANCELLED";
                    break;
                }
                final KingResourceRegistry.View view;
                try {
                    view = registry.view(id);
                } catch (RuntimeException unavailable) {
                    skipped++;
                    continue;
                }
                if (view != null && !"REJECTED".equals(view.state)
                        && !"VERIFIED".equals(view.state) && !"RECOVERED".equals(view.state)) {
                    continue;
                }
                synchronized (this) {
                    Entry e = items.get(id);
                    if (e == null || e.status != Status.EXHAUSTED) continue;
                    e.status = view == null || "REJECTED".equals(view.state)
                            ? Status.DROPPED : Status.DONE;
                    e.reason = view == null ? "UNKNOWN_RESOURCE"
                            : "REJECTED".equals(view.state) ? "REJECTED" : "ALREADY_SELECTABLE";
                }
                if (view == null || "REJECTED".equals(view.state)) dropped++;
                else recovered++;
            }
            if (!"CANCELLED".equals(status)) for (String id : due) {
                if (isCancelled(cancel)) {
                    status = "CANCELLED";
                    break;
                }
                Step step = preflight(id, nowMs);
                if (step.kind == StepKind.PROBE && !budget.tryCharge(KingStageBudget.Stage.RECOVERY, 1)) {
                    // Do not move TEMPORARILY_FAILED to RECOVERY_PENDING until a probe has budget.
                    status = "BUDGET_EXHAUSTED";
                    break;
                }
                if (step.kind == StepKind.PROBE && step.startRecovery) {
                    boolean started;
                    try {
                        started = registry.startRecovery(id, nowMs);
                    } catch (RuntimeException ex) {
                        started = false;
                    }
                    if (!started) {
                        budget.refund(KingStageBudget.Stage.RECOVERY, 1);
                        skipped++;
                        continue;
                    }
                }
                if (step.kind == StepKind.SKIP) {
                    skipped++;
                    synchronized (this) {
                        Entry e = items.get(id);
                        if (e != null && step.dueAt > e.nextAttemptAt) e.nextAttemptAt = step.dueAt;
                    }
                    continue;
                }
                if (step.kind == StepKind.DONE || step.kind == StepKind.DROP
                        || step.kind == StepKind.EXHAUST) {
                    synchronized (this) {
                        Entry e = items.get(id);
                        if (e != null) {
                            e.status = step.kind == StepKind.DONE ? Status.DONE
                                    : step.kind == StepKind.EXHAUST ? Status.EXHAUSTED : Status.DROPPED;
                            e.reason = step.reason;
                        }
                    }
                    if (step.kind == StepKind.DONE) recovered++;
                    else if (step.kind == StepKind.EXHAUST) exhausted++;
                    else dropped++;
                    continue;
                }
                if (!reserve(id)) {
                    // Undo the state transition as well: no durable reservation means no recovery attempt began.
                    if (step.startRecovery) {
                        try {
                            registry.abortRecoveryStart(id);
                        } catch (RuntimeException ignored) {
                            // Keep the storage failure as the primary result; reconciliation runs on the next drain.
                        }
                    }
                    status = "STORAGE_FAILED";
                    break;
                }
                // Probe runs without the queue monitor. Probe failures are ordinary failures, never rejections.
                probed++;
                Attempt attempt;
                try {
                    attempt = probe.attempt(id, nowMs);
                    if (attempt == null) attempt = Attempt.failed("PROBE_NO_RESULT");
                } catch (RuntimeException ex) {
                    attempt = Attempt.failed("PROBE_EXCEPTION");
                }
                Settled s = settle(id, attempt, nowMs);
                switch (s) {
                    case RECOVERED: recovered++; break;
                    case FAILED: failed++; break;
                    case EXHAUSTED: exhausted++; failed++; break;
                    case INVALID: invalid++; dropped++; break;
                    default: break;
                }
            }
        } finally {
            synchronized (this) {
                // Cleared first, so no later failure can leave the queue permanently BUSY.
                draining = false;
                removeTerminal();
                saved = checkpointLocked();
            }
        }
        return new DrainResult(status, probed, recovered, failed, invalid, exhausted, dropped, skipped, saved);
    }

    private static boolean isCancelled(KingSelectionPipeline.Cancellation cancel) {
        if (cancel == null) return false;
        try {
            return cancel.isCancelled();
        } catch (RuntimeException | AssertionError callbackFailure) {
            // Cancellation sources are external; callback failure must stop the drain before new work starts.
            return true;
        }
    }

    private enum StepKind { PROBE, DONE, DROP, EXHAUST, SKIP }

    private static final class Step {
        final StepKind kind;
        final String reason;
        final long dueAt;
        final boolean startRecovery;

        Step(StepKind kind, String reason) {
            this(kind, reason, 0L, false);
        }

        Step(StepKind kind, String reason, long dueAt) {
            this(kind, reason, dueAt, false);
        }

        Step(StepKind kind, String reason, long dueAt, boolean startRecovery) {
            this.kind = kind;
            this.reason = reason;
            this.dueAt = dueAt;
            this.startRecovery = startRecovery;
        }
    }

    private enum Settled { RECOVERED, FAILED, EXHAUSTED, INVALID, DROPPED_UNKNOWN }

    /** Decides what to do with a due item before probing. Registry state is the authority. */
    private Step preflight(String id, long nowMs) {
        KingResourceRegistry.View v;
        try {
            v = registry.view(id);
        } catch (RuntimeException ex) {
            return new Step(StepKind.SKIP, "REGISTRY_ERROR");
        }
        if (v == null) return new Step(StepKind.DROP, "UNKNOWN_RESOURCE");
        // Resolve terminal registry states before considering the persisted attempt counter.
        // A crash/restart must not turn a concurrently recovered or rejected resource into EXHAUSTED.
        switch (v.state) {
            case "VERIFIED":
            case "RECOVERED":
                return new Step(StepKind.DONE, "ALREADY_SELECTABLE");
            case "REJECTED":
                return new Step(StepKind.DROP, "REJECTED");
            default:
                break;
        }

        // A crash after reserving the final attempt leaves attempts == maxAttempts on disk.
        // Never run an extra probe after restart: the durable reservation already consumed the budget.
        Item queued = get(id);
        if (queued != null && queued.attempts >= maxAttempts) {
            if ("RECOVERY_PENDING".equals(v.state)) {
                // Close the interrupted attempt in the registry before marking the queue item exhausted.
                try {
                    if (!failureRecorder.recoveryFailed(id, "RETRY_BUDGET_EXHAUSTED", nowMs)) {
                        return new Step(StepKind.SKIP, "REGISTRY_ERROR");
                    }
                } catch (RuntimeException ex) {
                    return new Step(StepKind.SKIP, "REGISTRY_ERROR");
                }
            }
            return new Step(StepKind.EXHAUST, "RETRY_BUDGET_EXHAUSTED");
        }

        switch (v.state) {
            case "RECOVERY_PENDING":
                return new Step(StepKind.PROBE, "");
            case "TEMPORARILY_FAILED":
                // Defer the state transition until the drain has reserved budget for the probe.
                if (v.nextRetryAt <= nowMs) return new Step(StepKind.PROBE, "", 0L, true);
                return new Step(StepKind.SKIP, "NOT_DUE_IN_REGISTRY", v.nextRetryAt);
            default:
                // DISCOVERED, PENDING_VERIFICATION, DEGRADED: this resource needs verification, not recovery.
                return new Step(StepKind.DROP, "NOT_RECOVERY_STATE");
        }
    }

    private boolean reserve(String id) {
        synchronized (this) {
            Entry e = items.get(id);
            if (e == null) return false;
            e.attempts++;
            if (checkpointLocked()) return true;
            // The durable reservation did not land, so no probe may run and no retry budget
            // may be consumed in memory. Keep the prior count authoritative for a later retry.
            e.attempts--;
            return false;
        }
    }

    /** Applies one probe result to the item and the registry, and records the evidence. */
    private Settled settle(String id, Attempt attempt, long nowMs) {
        synchronized (this) {
            Entry e = items.get(id);
            if (e == null) return Settled.DROPPED_UNKNOWN;
            Attempt a = attempt;
            // A recovery without complete evidence is a failure: an unverified candidate is never promoted.
            if (a.outcome == Outcome.RECOVERED) {
                if (a.evidence == null || !a.evidence.isComplete()) {
                    a = Attempt.failed("EVIDENCE_INCOMPLETE");
                } else if (!KingEvidencePolicy.isFresh(a.evidence.observedAtMs, nowMs)) {
                    // Complete but stale or future-dated measurements cannot promote a resource.
                    a = Attempt.failed("EVIDENCE_STALE");
                }
            }
            try {
                switch (a.outcome) {
                    case RECOVERED: {
                        if (registry.recovered(id, a.evidence, nowMs)) {
                            e.status = Status.DONE;
                            e.reason = "RECOVERED";
                            remember(new Record(id, e.attempts, Outcome.RECOVERED, "RECOVERED", nowMs,
                                    a.evidence.testId));
                            return Settled.RECOVERED;
                        }
                        return failLocked(e, id, "REGISTRY_REFUSED", nowMs);
                    }
                    case INVALID: {
                        if (!registry.markInvalid(id, a.reason)) {
                            return failLocked(e, id, "INVALID_REFUSED", nowMs);
                        }
                        e.status = Status.DROPPED;
                        e.reason = "INVALID:" + a.reason;
                        remember(new Record(id, e.attempts, Outcome.INVALID, e.reason, nowMs, null));
                        return Settled.INVALID;
                    }
                    default:
                        return failLocked(e, id, a.reason, nowMs);
                }
            } catch (RuntimeException ex) {
                // Registry trouble keeps the item queued; it is counted as a failed attempt, nothing is rejected.
                return failLocked(e, id, "REGISTRY_ERROR", nowMs);
            }
        }
    }

    private Settled failLocked(Entry e, String id, String reason, long nowMs) {
        e.reason = sanitize(reason);
        boolean registryTransitioned;
        KingResourceRegistry.View v;
        try {
            registryTransitioned = failureRecorder.recoveryFailed(id, e.reason, nowMs);
            v = registry.view(id);
        } catch (RuntimeException ex) {
            // A registry/storage fault must not escape settlement and strand the queue in an
            // ambiguous in-flight state. Keep the durable item retryable; preflight will reconcile
            // against the registry before any subsequent probe.
            e.status = Status.QUEUED;
            e.reason = "REGISTRY_TRANSITION_FAILED";
            e.nextAttemptAt = KingDeadlineMath.addSaturated(
                    nowMs, KingCapabilityState.retryDelayMs(Math.max(1, e.attempts)));
            remember(new Record(id, e.attempts, Outcome.FAILED, e.reason, nowMs, null));
            return Settled.FAILED;
        }
        remember(new Record(id, e.attempts, Outcome.FAILED, e.reason, nowMs, null));

        // Reconcile against the registry after every failed transition. It remains the authority:
        // never leave a completed/rejected resource in the retry queue, and never exhaust an item
        // while the registry is still RECOVERY_PENDING.
        if (v == null) {
            e.status = Status.DROPPED;
            e.reason = "UNKNOWN_RESOURCE";
            return Settled.DROPPED_UNKNOWN;
        }
        if ("VERIFIED".equals(v.state) || "RECOVERED".equals(v.state)) {
            e.status = Status.DONE;
            e.reason = "ALREADY_SELECTABLE";
            return Settled.RECOVERED;
        }
        if ("REJECTED".equals(v.state)) {
            e.status = Status.DROPPED;
            e.reason = "REJECTED";
            return Settled.INVALID;
        }

        if ("RECOVERY_PENDING".equals(v.state)) {
            // The registry refused to settle the in-flight attempt. Keep the queue retryable,
            // but defer it; preflight will reconcile again rather than silently exhausting it.
            e.status = Status.QUEUED;
            e.reason = registryTransitioned ? e.reason : "REGISTRY_TRANSITION_FAILED";
            e.nextAttemptAt = KingDeadlineMath.addSaturated(
                    nowMs, KingCapabilityState.retryDelayMs(Math.max(1, e.attempts)));
            return Settled.FAILED;
        }

        if (!"TEMPORARILY_FAILED".equals(v.state)) {
            e.status = Status.DROPPED;
            e.reason = "NOT_RECOVERABLE";
            return Settled.DROPPED_UNKNOWN;
        }

        long registryDue = v.nextRetryAt;
        if (e.attempts >= maxAttempts) {
            e.status = Status.EXHAUSTED;
            e.reason = "RETRY_BUDGET_EXHAUSTED";
            return Settled.EXHAUSTED;
        }
        e.status = Status.QUEUED;
        // The later of the queue's backoff and the registry's schedule, so an item is never due before the registry allows.
        e.nextAttemptAt = Math.max(KingDeadlineMath.addSaturated(nowMs, KingCapabilityState.retryDelayMs(e.attempts)), registryDue);
        return Settled.FAILED;
    }

    private void remember(Record r) {
        evidence.addLast(r);
        while (evidence.size() > MAX_EVIDENCE) evidence.pollFirst();
    }

    private void removeTerminal() {
        items.values().removeIf(e -> e.status == Status.DONE || e.status == Status.DROPPED);
    }

    public synchronized Item get(String resourceId) {
        Entry e = resourceId == null ? null : items.get(resourceId);
        return e == null ? null : new Item(e.id, e.status, e.attempts, e.nextAttemptAt, e.reason);
    }

    public synchronized List<Item> snapshot() {
        List<Item> out = new ArrayList<>(items.size());
        for (Entry e : items.values()) {
            out.add(new Item(e.id, e.status, e.attempts, e.nextAttemptAt, e.reason));
        }
        return Collections.unmodifiableList(out);
    }

    public synchronized List<Record> evidence() {
        return Collections.unmodifiableList(new ArrayList<>(evidence));
    }

    /**
     * Returns the bounded recovery history for one resource without exposing the queue's
     * internal deque. Records are immutable and the returned list is detached.
     */
    public synchronized List<Record> evidenceFor(String resourceId) {
        if (resourceId == null || !ID.matcher(resourceId).matches()) {
            return Collections.emptyList();
        }
        List<Record> out = new ArrayList<>();
        for (Record record : evidence) {
            if (resourceId.equals(record.resourceId)) out.add(record);
        }
        return Collections.unmodifiableList(out);
    }

    public synchronized int size() {
        return items.size();
    }

    /** True when the last checkpoint write failed. In-memory state is still authoritative. */
    public synchronized boolean checkpointFailed() {
        return checkpointFailed;
    }

    /** True when an existing checkpoint was unreadable and was refused, leaving the queue empty. */
    public synchronized boolean checkpointRefused() {
        return checkpointRefused;
    }

    /** Lines of the checkpoint that were ignored on load because they were malformed or over budget. */
    public synchronized int skippedOnLoad() {
        return skippedOnLoad;
    }

    private boolean checkpointLocked() {
        if (checkpoint == null) return true;
        File absolute = checkpoint.getAbsoluteFile();
        File parent = absolute.getParentFile();
        if (parent == null) {
            checkpointFailed = true;
            return false;
        }
        File tmp = null;
        try {
            // A fixed sibling name lets two queue instances overwrite each other's staged bytes.
            // Use an exclusively-created sibling so every writer owns an isolated staging file.
            tmp = File.createTempFile("king-", ".tmp", parent);
            StringBuilder sb = new StringBuilder(mac == null ? HEADER : HEADER_AUTH).append('\n');
            for (Entry e : items.values()) {
                sb.append(e.id).append('\t').append(e.status.name()).append('\t').append(e.attempts).append('\t')
                        .append(e.nextAttemptAt).append('\t').append(e.reason).append('\n');
            }
            if (mac != null) {
                // Computed before the MAC line is appended: the tag covers exactly the body that is verified on load.
                String tag = mac.tag(sb.toString());
                sb.append(MAC_PREFIX).append(tag).append('\n');
            }
            try (FileOutputStream fos = new FileOutputStream(tmp);
                 Writer w = new OutputStreamWriter(fos, StandardCharsets.UTF_8)) {
                w.write(sb.toString());
                w.flush();
                fos.getFD().sync();
            }
            KingAtomicFile.replace(tmp, checkpoint);
            checkpointFailed = false;
            return true;
        } catch (IOException | KingStorageException | RuntimeException ex) {
            checkpointFailed = true;
            if (tmp != null) tmp.delete();
            return false;
        }
    }

    private void load(File file) {
        String body;
        try {
            // Enforce the byte ceiling while reading, not only from the initial file length: the
            // checkpoint may be replaced or grow between stat() and read().
            if (file.length() > MAX_CHECKPOINT_BYTES) {
                checkpointRefused = true;
                items.clear();
                return;
            }
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(Math.min(
                    MAX_CHECKPOINT_BYTES, Math.max(32, (int) file.length())));
            try (FileInputStream input = new FileInputStream(file)) {
                byte[] buffer = new byte[4096];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (bytes.size() > MAX_CHECKPOINT_BYTES - count) {
                        checkpointRefused = true;
                        items.clear();
                        return;
                    }
                    bytes.write(buffer, 0, count);
                }
            }
            // Replacement decoding can turn corrupted bytes into apparently valid queue fields.
            // A checkpoint is state, not user text: malformed UTF-8 must fail closed.
            body = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
        } catch (IOException | RuntimeException ex) {
            checkpointRefused = true;
            items.clear();
            return;
        }
        if (mac != null) {
            body = verifiedBody(body);
            if (body == null) {
                // Tampered, unsigned or foreign checkpoint: nothing is restored and no new work is accepted, so the
                // retry budget cannot be reset by editing or deleting the file.
                checkpointRefused = true;
                items.clear();
                return;
            }
        }
        try (BufferedReader r = new BufferedReader(new java.io.StringReader(body))) {
            String header = r.readLine();
            if (!(mac == null ? HEADER : HEADER_AUTH).equals(header)) {
                checkpointRefused = true;
                return;
            }
            String line;
            while ((line = r.readLine()) != null) {
                String[] f = line.split("\t", -1);
                if (f.length != 5 || !ID.matcher(f[0]).matches()) {
                    if (mac != null) {
                        checkpointRefused = true;
                        items.clear();
                        return;
                    }
                    skippedOnLoad++;
                    continue;
                }
                Status st;
                int attempts;
                long due;
                try {
                    st = Status.valueOf(f[1]);
                    attempts = Integer.parseInt(f[2]);
                    due = Long.parseLong(f[3]);
                } catch (IllegalArgumentException ex) {
                    if (mac != null) {
                        checkpointRefused = true;
                        items.clear();
                        return;
                    }
                    skippedOnLoad++;
                    continue;
                }
                if (attempts < 0 || attempts > maxAttempts || due < 0 || items.size() >= MAX_ITEMS
                        || st == Status.DONE || st == Status.DROPPED || items.containsKey(f[0])) {
                    // An authenticated checkpoint is produced only by this queue and must be internally
                    // consistent. Partial restoration could silently discard retry budget, so fail closed.
                    if (mac != null) {
                        checkpointRefused = true;
                        items.clear();
                        return;
                    }
                    // Legacy v1 checkpoints retain their tolerant row-by-row recovery behaviour.
                    skippedOnLoad++;
                    continue;
                }
                Entry e = new Entry(f[0]);
                // An item that was being probed at a crash is restored as QUEUED and probed again. Probes are
                // idempotent, and a registry left in RECOVERY_PENDING is accepted by the preflight.
                e.status = st;
                e.attempts = attempts;
                e.nextAttemptAt = due;
                e.reason = sanitize(f[4]);
                items.put(e.id, e);
            }
        } catch (IOException | RuntimeException ex) {
            checkpointRefused = true;
            items.clear();
        }
    }

    /** Returns the checkpoint body when its trailing MAC line verifies against it, otherwise null. */
    private String verifiedBody(String text) {
        int cut = text.lastIndexOf("\nMAC\t");
        if (cut < 0) return null;
        String body = text.substring(0, cut + 1);
        String tail = text.substring(cut + 1 + MAC_PREFIX.length());
        if (tail.endsWith("\n")) tail = tail.substring(0, tail.length() - 1);
        if (tail.indexOf('\n') >= 0) return null;
        byte[] given = tail.getBytes(StandardCharsets.UTF_8);
        byte[] expected;
        try {
            expected = mac.tag(body).getBytes(StandardCharsets.UTF_8);
        } catch (KingStorageException | RuntimeException ex) {
            return null;
        }
        return java.security.MessageDigest.isEqual(expected, given) ? body : null;
    }

    /** HMAC-SHA256 of the text, hex encoded. */
    static String mac(byte[] key, String text) {
        try {
            javax.crypto.Mac m = javax.crypto.Mac.getInstance("HmacSHA256");
            m.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            return KingCursorCodec.hex(m.doFinal(text.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalStateException("HmacSHA256 unavailable", ex);
        }
    }

    /**
     * Reasons are codes (for example NET, EVIDENCE_INCOMPLETE, INVALID:BAD_CONFIG), never free text. Anything that is
     * not a code becomes UNSPECIFIED, so probe messages can never carry config fragments into storage or logs.
     */
    static String sanitize(String reason) {
        if (reason == null || !REASON.matcher(reason).matches()) return "UNSPECIFIED";
        return reason;
    }
}
