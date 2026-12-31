package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.security.SecureRandom;
import java.util.Set;

/**
 * Stable registry of server resources, one record per (config fingerprint, core).
 * A resource moves through the real KingCapabilityState machine. A transient failure never removes a
 * resource; only an explicit markInvalid does. Resources restored from disk never come back as
 * VERIFIED without fresh evidence. Thread-safe; every public method takes the registry lock.
 */
public final class KingResourceRegistry {

    public static final int MAX_RESOURCES = Integer.MAX_VALUE;
    public static final long MAX_RAW_BYTES = Long.MAX_VALUE;
    public static final long RESOURCE_TTL_MS = 7L * 24L * 60L * 60L * 1000L;
    public static final int MAX_EVENTS = 20;
    private static final String HEADER = "KING-RESOURCES v1";

    public enum Kind { ONLINE, OFFLINE, PERSONAL, SCANNER }

    public enum AddStatus { ADDED, DUPLICATE_MERGED, INVALID, FULL }

    public static final class AddResult {
        public final AddStatus status;
        public final List<String> resourceIds;
        public final List<String> issues;

        AddResult(AddStatus status, List<String> resourceIds, List<String> issues) {
            this.status = status;
            this.resourceIds = Collections.unmodifiableList(new ArrayList<>(resourceIds));
            this.issues = Collections.unmodifiableList(new ArrayList<>(issues));
        }
    }

    public static final class View {
        public final String id;
        public final String core;
        public final String protocol;
        public final String state;
        public final int failures;
        public final long nextRetryAt;
        public final boolean expired;
        public final int duplicates;
        public final List<String> sources;
        public final List<String> events;

        View(Entry e) {
            this.id = e.id;
            this.core = e.core;
            this.protocol = e.protocol;
            this.state = e.cap.state().name();
            this.failures = e.failures;
            this.nextRetryAt = e.nextRetryAt;
            this.expired = e.expired;
            this.duplicates = e.duplicates;
            this.sources = Collections.unmodifiableList(new ArrayList<>(e.sources));
            this.events = Collections.unmodifiableList(new ArrayList<>(e.events));
        }
    }

    public static final class Stats {
        public final Map<String, Integer> byKind = new HashMap<>();
        public final Map<String, Integer> byCore = new HashMap<>();
        public final Map<String, Integer> byProtocol = new HashMap<>();
        public int total;
        public int verified;
        public int unverified;
        public int failed;
        public int expired;
        public int duplicates;
    }

    /** Immutable counts for one core's source folder, including currently evidence-selectable resources. */
    public static final class FolderStats {
        public final int total;
        public final int selectable;
        public final int verified;
        public final int unverified;
        public final int failed;
        public final int expired;
        public final int discovered;
        public final int pendingVerification;
        public final int degraded;
        public final int temporarilyFailed;
        public final int recoveryPending;

        FolderStats(int total, int selectable, int verified, int unverified, int failed, int expired,
                    int discovered, int pendingVerification, int degraded,
                    int temporarilyFailed, int recoveryPending) {
            this.total = total;
            this.selectable = selectable;
            this.verified = verified;
            this.unverified = unverified;
            this.failed = failed;
            this.expired = expired;
            this.discovered = discovered;
            this.pendingVerification = pendingVerification;
            this.degraded = degraded;
            this.temporarilyFailed = temporarilyFailed;
            this.recoveryPending = recoveryPending;
        }
    }

    public static final class Page {
        public final List<String> resourceIds;
        public final String nextCursor;

        Page(List<String> ids, String next) {
            this.resourceIds = Collections.unmodifiableList(new ArrayList<>(ids));
            this.nextCursor = next;
        }
    }

    /** Outcome of a checked page request. Only OK carries resources; a failed page is never the first page. */
    public enum PageStatus {
        OK, INVALID_PAGE_SIZE, INVALID_TIMESTAMP, UNKNOWN_CURSOR, CORRUPTED_CURSOR, TAMPERED_CURSOR, EXPIRED_CURSOR,
        REGISTRY_MISMATCH, ANCHOR_GONE, DUPLICATE_CURSOR
    }

    public static final class CursorPage {
        public final PageStatus status;
        public final List<String> resourceIds;
        public final String nextCursor;
        /** True when the registry changed since the cursor was issued. Resumption still follows the anchor. */
        public final boolean snapshotChanged;
        public final String reason;

        CursorPage(PageStatus status, List<String> ids, String next, boolean snapshotChanged, String reason) {
            this.status = status;
            this.resourceIds = Collections.unmodifiableList(new ArrayList<>(ids));
            this.nextCursor = next;
            this.snapshotChanged = snapshotChanged;
            this.reason = reason;
        }

        static CursorPage failed(PageStatus status, String reason) {
            return new CursorPage(status, new ArrayList<String>(), null, false, reason);
        }
    }

    /** A selectable resource and the failover candidate built from its stored config. */
    public static final class Selectable {
        public final String resourceId;
        public final KingFailoverPlanner.Candidate candidate;

        Selectable(String resourceId, KingFailoverPlanner.Candidate candidate) {
            this.resourceId = resourceId;
            this.candidate = candidate;
        }
    }

    public static final int MAX_PAGE = Integer.MAX_VALUE;

    private static final class Entry {
        String id;
        String fingerprint;
        String core;
        String protocol;
        String host;
        int port;
        String raw;
        final Set<String> sources = new LinkedHashSet<>();
        final Set<String> kinds = new LinkedHashSet<>();
        long createdAt;
        long lastValidatedAt;
        long expiresAt;
        long nextRetryAt;
        int failures;
        int duplicates;
        boolean expired;
        /** Observation time of the evidence that justified the current VERIFIED or RECOVERED state; 0 when none. */
        long evidenceObservedAt;
        KingCapabilityState cap;
        final ArrayDeque<String> events = new ArrayDeque<>();

        void event(String code) {
            events.addLast(code);
            while (events.size() > MAX_EVENTS) events.removeFirst();
        }
    }

    private final Map<String, Entry> byId = new HashMap<>();
    private long totalRawBytes = 0L;
    private final String instanceId;
    private final KingCursorCodec cursors;
    private long revision = 0L;
    /** Set once a KingRecoveryQueue is attached. From then on the queue is the only scheduler of recoveries. */
    private boolean recoveryQueueAttached = false;
    private long legacyScheduleRefusals = 0L;

    public KingResourceRegistry() {
        this(new KingCursorCodec(new SecureRandom()));
    }

    KingResourceRegistry(KingCursorCodec codec) {
        this.cursors = codec;
        byte[] id = new byte[12];
        new SecureRandom().nextBytes(id);
        this.instanceId = KingCursorCodec.hex(id);
    }

    /** Increases on every change to what a listing can return. Cursors record the revision they were issued at. */
    public synchronized long revision() {
        return revision;
    }

    /** Revision is monotonic: saturation is safer than wrapping and reviving an old cursor snapshot. */
    private void bumpRevision() {
        if (revision < Long.MAX_VALUE) revision++;
    }

    private static long rawBytes(Entry e) {
        return e.raw.getBytes(StandardCharsets.UTF_8).length;
    }

    private void put(Entry e) {
        Entry old = byId.put(e.id, e);
        if (old != null) totalRawBytes -= rawBytes(old);
        totalRawBytes = saturatedAddNonNegative(totalRawBytes, rawBytes(e));
        bumpRevision();
    }

    private void remove(String id) {
        Entry old = byId.remove(id);
        if (old != null) {
            totalRawBytes -= rawBytes(old);
            bumpRevision();
        }
    }

    /** Multiplies non-negative byte counts without allowing overflow to bypass capacity checks. */
    static long saturatedMultiplyNonNegative(long value, int count) {
        if (value < 0L || count < 0) return Long.MAX_VALUE;
        if (value == 0L || count == 0) return 0L;
        return value > Long.MAX_VALUE / (long) count
                ? Long.MAX_VALUE : value * (long) count;
    }

    /** Adds non-negative accounting values without wrapping into available capacity. */
    static long saturatedAddNonNegative(long left, long right) {
        if (left < 0L || right < 0L) return Long.MAX_VALUE;
        return left > Long.MAX_VALUE - right ? Long.MAX_VALUE : left + right;
    }

    private boolean wouldExceed(long extraBytes) {
        if (extraBytes < 0L || totalRawBytes < 0L || totalRawBytes > MAX_RAW_BYTES) return true;
        return byId.size() >= MAX_RESOURCES || extraBytes > MAX_RAW_BYTES - totalRawBytes;
    }

    /** Stable id: the same config and core always produce the same id. */
    public static String idOf(String fingerprint, String core) {
        return "r-" + KingConfigModel.sha256Hex(fingerprint + "|" + core).substring(0, 24);
    }

    public synchronized AddResult add(String rawConfig, String coreHint, Kind kind, String sourceId, long nowMs) {
        List<String> issues = new ArrayList<>();
        if (rawConfig == null || kind == null || nowMs < 0L) {
            issues.add("INVALID_ARGUMENT");
            return new AddResult(AddStatus.INVALID, new ArrayList<String>(), issues);
        }
        if (sourceId != null && sourceId.getBytes(StandardCharsets.UTF_8).length > 4096) {
            issues.add("SOURCE_ID_TOO_LARGE");
            return new AddResult(AddStatus.INVALID, new ArrayList<String>(), issues);
        }
        KingConfigIntelligence.Analysis a = KingConfigIntelligence.analyze(rawConfig);
        if (!a.valid()) {
            for (KingConfigIntelligence.Issue i : a.issues) issues.add(i.toString());
            return new AddResult(AddStatus.INVALID, new ArrayList<String>(), issues);
        }
        KingConfigModel model = a.model;
        long rawLen = rawConfig.getBytes(StandardCharsets.UTF_8).length;
        List<String> targets = new ArrayList<>(KingConfigIntelligence.compatibleCores(model.protocol));
        if (coreHint != null) {
            String wanted = KingCoreIds.normalize(coreHint);
            if (!targets.contains(wanted)) {
                issues.add("INCOMPATIBLE_CORE(" + wanted + ")");
                return new AddResult(AddStatus.INVALID, new ArrayList<String>(), issues);
            }
            targets = Collections.singletonList(wanted);
        }
        String fp = model.fingerprint();
        // Plan the complete multi-core insertion before mutating anything. A VLESS/Trojan/
        // VMess import must never leave only a subset of its compatible core records because
        // the registry ran out of capacity halfway through the operation.
        List<String> ids = new ArrayList<>();
        List<String> missingCores = new ArrayList<>();
        int duplicateCount = 0;
        for (String core : targets) {
            String id = idOf(fp, core);
            if (byId.containsKey(id)) duplicateCount++;
            else missingCores.add(core);
        }
        long requiredBytes = saturatedMultiplyNonNegative(rawLen, missingCores.size());
        int requiredSlots = missingCores.size();
        List<String> evictionIds = new ArrayList<>();
        int reclaimSlots = 0;
        long reclaimBytes = 0L;
        if (requiredSlots > 0) {
            List<Entry> rejected = new ArrayList<>();
            for (Entry candidate : byId.values()) {
                if (candidate.cap.state() == KingCapabilityState.State.REJECTED) rejected.add(candidate);
            }
            Collections.sort(rejected, new Comparator<Entry>() {
                @Override public int compare(Entry a, Entry b) { return a.id.compareTo(b.id); }
            });
            for (Entry candidate : rejected) {
                long remainingSlots = (long) byId.size() - reclaimSlots;
                long remainingBytes = totalRawBytes - reclaimBytes;
                if (remainingSlots + requiredSlots <= (long) MAX_RESOURCES
                        && remainingBytes >= 0L && requiredBytes <= MAX_RAW_BYTES - remainingBytes) break;
                evictionIds.add(candidate.id);
                reclaimSlots++;
                reclaimBytes = saturatedAddNonNegative(reclaimBytes, rawBytes(candidate));
            }
            long remainingSlots = (long) byId.size() - reclaimSlots;
            long remainingBytes = totalRawBytes - reclaimBytes;
            if (remainingSlots < 0L || remainingSlots + requiredSlots > (long) MAX_RESOURCES
                    || remainingBytes < 0L || requiredBytes > MAX_RAW_BYTES - remainingBytes) {
                issues.add("REGISTRY_FULL");
                return new AddResult(AddStatus.FULL, ids, issues);
            }
        }
        for (String victimId : evictionIds) remove(victimId);
        boolean anyNew = false;
        for (String core : targets) {
            String id = idOf(fp, core);
            Entry e = byId.get(id);
            if (e != null) {
                if (e.duplicates < Integer.MAX_VALUE) e.duplicates++;
                boolean changed = e.sources.add(sourceLabel(kind, sourceId));
                changed |= e.kinds.add(kind.name());
                e.event("duplicate-merged");
                // Duplicate/provenance changes are visible in views and exports and must
                // invalidate revision-bound cursors just like insertion or state changes.
                bumpRevision();
                ids.add(id);
                continue;
            }
            Entry n = new Entry();
            n.id = id;
            n.fingerprint = fp;
            n.core = core;
            n.protocol = model.protocol.name();
            n.host = model.host;
            n.port = model.port;
            n.raw = rawConfig;
            n.sources.add(sourceLabel(kind, sourceId));
            n.kinds.add(kind.name());
            n.createdAt = nowMs;
            n.lastValidatedAt = 0L;
            n.expiresAt = KingDeadlineMath.addSaturated(nowMs, RESOURCE_TTL_MS);
            n.cap = new KingCapabilityState();
            n.event("added");
            put(n);
            ids.add(id);
            anyNew = true;
        }
        AddStatus status = anyNew ? AddStatus.ADDED : AddStatus.DUPLICATE_MERGED;
        return new AddResult(status, ids, issues);
    }

    /**
     * Invalidates a prior VERIFIED/RECOVERED selection state before a new run-bound verification.
     * Historical evidence remains in the repository for diagnostics, but cannot keep this resource
     * selectable while the current run is being measured.
     */
    public synchronized boolean beginRunVerification(String id, String runId) {
        if (id == null || id.isEmpty() || runId == null || runId.isEmpty()) return false;
        Entry e = byId.get(id);
        if (e == null) return false;
        KingCapabilityState.State state = e.cap.state();
        if (state != KingCapabilityState.State.VERIFIED
                && state != KingCapabilityState.State.RECOVERED) return false;
        if (!e.cap.markDegraded("run-bound verification required: " + runId)) return false;
        e.event("run-verification-required");
        bumpRevision();
        return true;
    }

    /**
     * Restores a prior selectable state after a run-bound verification exits without a verdict.
     * Evidence timestamps and retry metadata are untouched; only the temporary invalidation is rolled back.
     */
    public synchronized boolean cancelRunVerification(String id, KingCapabilityState.State previousState) {
        if (previousState != KingCapabilityState.State.VERIFIED
                && previousState != KingCapabilityState.State.RECOVERED) return false;
        Entry e = byId.get(id);
        if (e == null || !e.cap.restoreSelectableState(previousState)) return false;
        e.event("run-verification-cancelled");
        bumpRevision();
        return true;
    }

    /**
     * Records VERIFIED. Evidence is checked first: incomplete evidence changes nothing. Complete evidence on a
     * DISCOVERED resource starts verification first, so no path skips the evidence gate.
     */
    public synchronized boolean markVerified(String id, KingCapabilityState.Evidence ev, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        if (e == null) return false;
        if (ev == null || !ev.isComplete()) return false;
        if (!KingEvidencePolicy.isFresh(ev.observedAtMs, nowMs)) return false;
        if (e.cap.state() == KingCapabilityState.State.DISCOVERED) {
            e.cap.startVerification();
            e.event("verification-started");
        }
        boolean ok = e.cap.markVerified(ev);
        if (ok) {
            e.lastValidatedAt = nowMs;
            e.evidenceObservedAt = ev.observedAtMs;
            e.expired = false;
            e.expiresAt = KingDeadlineMath.addSaturated(nowMs, RESOURCE_TTL_MS);
            e.failures = 0;
            e.event("verified");
            bumpRevision();
        }
        return ok;
    }

    public synchronized boolean recordTransientFailure(String id, String reason, long nowMs) {
        if (nowMs < 0L || reason == null || reason.trim().isEmpty()) return false;
        Entry e = byId.get(id);
        if (e == null) return false;
        KingCapabilityState.State s = e.cap.state();
        if (s == KingCapabilityState.State.TEMPORARILY_FAILED) {
            if (e.failures < Integer.MAX_VALUE) e.failures++;
            e.nextRetryAt = KingDeadlineMath.addSaturated(nowMs, KingCapabilityState.retryDelayMs(e.failures));
            e.event("failure-repeated");
            bumpRevision();
            return true;
        }
        // Refuse illegal transitions before touching retry metadata. In particular, a REJECTED
        // resource is terminal and must not accumulate retries or change the registry revision.
        if (!KingCapabilityState.isTransitionAllowed(s, KingCapabilityState.State.TEMPORARILY_FAILED)) {
            return false;
        }
        boolean ok = e.cap.markTransientFailure(reason);
        if (ok) {
            if (e.failures < Integer.MAX_VALUE) e.failures++;
            e.nextRetryAt = KingDeadlineMath.addSaturated(nowMs, KingCapabilityState.retryDelayMs(e.failures));
        }
        if (ok) bumpRevision();
        if (ok) e.event("transient-failure");
        return ok;
    }

    /**
     * Moves every due temporary failure to RECOVERY_PENDING and returns their ids. This is the legacy schedule for
     * registries without a recovery queue. Once a KingRecoveryQueue is attached it is refused (empty result, counted),
     * so recovery has exactly one owner and the queue's retry budget cannot be bypassed.
     */
    public synchronized List<String> startDueRecoveries(long nowMs) {
        if (nowMs < 0L) return new ArrayList<>();
        if (recoveryQueueAttached) {
            if (legacyScheduleRefusals < Long.MAX_VALUE) legacyScheduleRefusals++;
            return new ArrayList<>();
        }
        List<String> due = new ArrayList<>();
        boolean changed = false;
        for (Entry e : byId.values()) {
            if (e.cap.state() == KingCapabilityState.State.TEMPORARILY_FAILED && e.nextRetryAt <= nowMs) {
                if (e.cap.scheduleRecovery()) {
                    e.event("recovery-scheduled");
                    due.add(e.id);
                    changed = true;
                }
            }
        }
        if (changed) bumpRevision();
        Collections.sort(due);
        return due;
    }

    /** Called by KingRecoveryQueue when it takes ownership of recovery scheduling for this registry. */
    synchronized void attachRecoveryQueue() {
        recoveryQueueAttached = true;
    }

    /** Number of times the legacy schedule was refused because a recovery queue owns recovery. */
    public synchronized long legacyScheduleRefusals() {
        return legacyScheduleRefusals;
    }

    /**
     * Moves one temporary failure to RECOVERY_PENDING once its retry time has passed. Used by KingRecoveryQueue,
     * which schedules each item on its own budget. Returns false for any other state or an item not yet due.
     */
    public synchronized boolean startRecovery(String id, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        if (e == null || e.cap.state() != KingCapabilityState.State.TEMPORARILY_FAILED || e.nextRetryAt > nowMs) {
            return false;
        }
        if (!e.cap.scheduleRecovery()) return false;
        e.event("recovery-scheduled");
        bumpRevision();
        return true;
    }

    /** Reverses a just-started recovery when its durable attempt reservation failed. */
    public synchronized boolean abortRecoveryStart(String id) {
        Entry e = byId.get(id);
        if (e == null || !e.cap.recoveryRetryFailed("RECOVERY_RESERVATION_ABORTED")) return false;
        e.event("recovery-start-aborted");
        bumpRevision();
        return true;
    }

    public synchronized boolean recoveryFailed(String id, String reason, long nowMs) {
        if (nowMs < 0L || reason == null || reason.trim().isEmpty()) return false;
        Entry e = byId.get(id);
        if (e == null || !e.cap.recoveryRetryFailed(reason)) return false;
        if (e.failures < Integer.MAX_VALUE) e.failures++;
        e.nextRetryAt = KingDeadlineMath.addSaturated(nowMs, KingCapabilityState.retryDelayMs(e.failures));
        e.event("recovery-failed");
        bumpRevision();
        return true;
    }

    /**
     * Compatibility entry point retained for existing callers. New recovery code must use the evidence-bearing
     * overload so the registry never refreshes the age of an older measurement.
     */
    @Deprecated
    public synchronized boolean recovered(String id, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        if (e == null || !e.cap.recoveredOk()) return false;
        e.lastValidatedAt = nowMs;
        e.evidenceObservedAt = nowMs;
        e.expired = false;
        e.expiresAt = KingDeadlineMath.addSaturated(nowMs, RESOURCE_TTL_MS);
        e.failures = 0;
        e.event("recovered-legacy");
        bumpRevision();
        return true;
    }

    /**
     * Promotes a recovery only with complete, fresh evidence. The evidence observation time is preserved exactly;
     * a later queue settlement must never make an old measurement appear newer than it is.
     */
    public synchronized boolean recovered(String id, KingCapabilityState.Evidence evidence, long nowMs) {
        if (nowMs < 0L || evidence == null || !evidence.isComplete()
                || !KingEvidencePolicy.isFresh(evidence.observedAtMs, nowMs)) return false;
        Entry e = byId.get(id);
        if (e == null || !e.cap.recoveredOk()) return false;
        e.lastValidatedAt = nowMs;
        e.evidenceObservedAt = evidence.observedAtMs;
        e.expired = false;
        e.expiresAt = KingDeadlineMath.addSaturated(nowMs, RESOURCE_TTL_MS);
        e.failures = 0;
        e.event("recovered");
        bumpRevision();
        return true;
    }

    /** Only an explicit invalidity verdict makes a resource REJECTED. */
    public synchronized boolean markInvalid(String id, String reason) {
        Entry e = byId.get(id);
        if (e == null || !e.cap.markInvalid(reason)) return false;
        e.event("invalid");
        bumpRevision();
        return true;
    }

    /**
     * Applies expiry. A resource expires when its resource TTL has passed, or when the evidence behind its VERIFIED or
     * RECOVERED state is older than KingEvidencePolicy.TTL_MS. An expired VERIFIED or RECOVERED resource moves to
     * DEGRADED, so a historical VERIFIED state can never make it selectable. Nothing is removed. Returns the number of
     * resources newly flagged expired.
     */
    public synchronized int expire(long nowMs) {
        if (nowMs < 0L) throw new IllegalArgumentException("negative expiry time");
        int n = 0;
        boolean changed = false;
        for (Entry e : byId.values()) {
            KingCapabilityState.State state = e.cap.state();
            boolean verified = state == KingCapabilityState.State.VERIFIED
                    || state == KingCapabilityState.State.RECOVERED;
            boolean ttlPassed = e.expiresAt <= nowMs;
            boolean evidenceStale = verified && isEvidenceStale(e, nowMs);
            if (!e.expired && (ttlPassed || evidenceStale)) {
                e.expired = true;
                e.event("expired");
                n++;
                changed = true;
            }
            if (e.expired && verified && e.cap.markDegraded("expired: evidence or resource TTL passed")) {
                e.event("degraded-expired");
                changed = true;
            }
        }
        // One atomic expiry sweep is one observable registry revision, regardless of how many
        // records changed or whether a record was both newly expired and degraded.
        if (changed) bumpRevision();
        return n;
    }

    /** True when the resource may be selected at nowMs: VERIFIED or RECOVERED, not expired, with fresh evidence. */
    private static boolean selectableAt(Entry e, long nowMs) {
        KingCapabilityState.State s = e.cap.state();
        return (s == KingCapabilityState.State.VERIFIED || s == KingCapabilityState.State.RECOVERED)
                && !e.expired && !isEvidenceStale(e, nowMs);
    }

    private static boolean isEvidenceStale(Entry e, long nowMs) {
        return e.evidenceObservedAt <= 0L || !KingEvidencePolicy.isFresh(e.evidenceObservedAt, nowMs);
    }

    /** Whether a resource may be selected right now. Historical VERIFIED alone is not enough. */
    public synchronized boolean isSelectable(String id, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        return e != null && selectableAt(e, nowMs);
    }

    /**
     * Moves a verified resource whose evidence or TTL has expired to DEGRADED, so verification must run again. The
     * record is kept. Returns false when the resource is not verified or is still selectable.
     */
    public synchronized boolean degradeExpired(String id, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        if (e == null) return false;
        KingCapabilityState.State s = e.cap.state();
        boolean verified = s == KingCapabilityState.State.VERIFIED || s == KingCapabilityState.State.RECOVERED;
        if (!verified || selectableAt(e, nowMs)) return false;
        if (!e.cap.markDegraded("expired: evidence or resource TTL passed")) return false;
        e.expired = true;
        e.event("degraded-expired");
        bumpRevision();
        return true;
    }

    /** Raw stored config of a resource, or null when unknown. Used by the verifier to split outbounds. */
    public synchronized String rawConfigOf(String id) {
        Entry e = byId.get(id);
        return e == null ? null : e.raw;
    }

    /**
     * Starts verification (DISCOVERED or TEMPORARILY_FAILED to PENDING_VERIFICATION). Returns false, and changes
     * nothing, when the transition is not allowed or the resource is unknown.
     */
    public synchronized boolean beginVerification(String id, long nowMs) {
        if (nowMs < 0L) return false;
        Entry e = byId.get(id);
        if (e == null) return false;
        if (e.cap.state() == KingCapabilityState.State.PENDING_VERIFICATION) return true;
        boolean ok = e.cap.startVerification();
        if (ok) {
            e.event("verification-started");
            bumpRevision();
        }
        return ok;
    }

    /** Rolls back a verifier-owned PENDING_VERIFICATION transition without erasing retry history. */
    public synchronized boolean cancelVerification(String id, KingCapabilityState.State previousState) {
        Entry e = byId.get(id);
        if (e == null || !e.cap.cancelVerification(previousState)) return false;
        e.event("verification-cancelled");
        bumpRevision();
        return true;
    }

    public synchronized View view(String id) {
        Entry e = byId.get(id);
        return e == null ? null : new View(e);
    }

    /** Selectable resources first (verified and not expired), then the rest; REJECTED never appears. */
    public synchronized Page page(String core, String cursor, int limit) {
        if (limit < 1) throw new IllegalArgumentException("limit must be positive");
        List<Entry> all = sortedListing(KingCoreIds.normalize(core));
        int start = 0;
        if (cursor != null) {
            int idx = indexOf(all, cursor);
            if (idx < 0) throw new IllegalArgumentException("unknown cursor");
            start = idx + 1;
        }
        List<String> out = new ArrayList<>();
        int end = (int) Math.min((long) all.size(), (long) start + (long) limit);
        for (int i = start; i < end; i++) out.add(all.get(i).id);
        String next = end < all.size() && !out.isEmpty() ? out.get(out.size() - 1) : null;
        return new Page(out, next);
    }

    /**
     * Checked pagination with signed cursors. Every failure is reported with its own status and an empty
     * page; an invalid cursor never starts again from the first page. Pass a null token for the first page.
     * A cursor that was issued before a change resumes after its anchor and reports snapshotChanged.
     */
    public synchronized CursorPage pageChecked(String core, String token, int limit, long nowMs) {
        return pageChecked(core, token, limit, nowMs, null);
    }

    /**
     * Kind-scoped authenticated pagination. The scope is included in the cursor MAC context,
     * so a continuation token cannot be replayed against another resource folder.
     */
    public synchronized CursorPage pageChecked(String core, String token, int limit, long nowMs, Kind kind) {
        if (nowMs < 0L) {
            return CursorPage.failed(PageStatus.INVALID_TIMESTAMP, "negative verification clock");
        }
        if (limit < 1 || limit > MAX_PAGE) {
            return CursorPage.failed(PageStatus.INVALID_PAGE_SIZE, "limit must be 1..500");
        }
        String want = KingCoreIds.normalize(core);
        String scope = kind == null ? want : want + ":" + kind.name();
        String anchor = null;
        boolean changed = false;
        if (token != null) {
            KingCursorCodec.Decoded d = cursors.verify(token, instanceId, scope, nowMs);
            switch (d.status) {
                case OK:
                    break;
                case UNKNOWN:
                    return CursorPage.failed(PageStatus.UNKNOWN_CURSOR, d.reason);
                case CORRUPTED:
                    return CursorPage.failed(PageStatus.CORRUPTED_CURSOR, d.reason);
                case TAMPERED:
                    return CursorPage.failed(PageStatus.TAMPERED_CURSOR, d.reason);
                case EXPIRED:
                    return CursorPage.failed(PageStatus.EXPIRED_CURSOR, d.reason);
                case REGISTRY_MISMATCH:
                    return CursorPage.failed(PageStatus.REGISTRY_MISMATCH, d.reason);
                default:
                    return CursorPage.failed(PageStatus.CORRUPTED_CURSOR, "malformed cursor");
            }
            anchor = d.anchor;
            changed = d.revision != revision;
        }
        List<Entry> all = sortedListing(want, kind);
        int start = 0;
        if (anchor != null) {
            int idx = indexOf(all, anchor);
            if (idx < 0) {
                return CursorPage.failed(PageStatus.ANCHOR_GONE, "resume point is no longer listed");
            }
            start = idx + 1;
        }
        int end = Math.min(all.size(), start + limit);
        List<String> out = new ArrayList<>();
        for (int i = start; i < end; i++) out.add(all.get(i).id);
        String next = null;
        if (end < all.size() && !out.isEmpty()) {
            String last = out.get(out.size() - 1);
            // Defensive loop guard: resumption is strictly after the anchor, so this cannot trigger unless the
            // ordering stops being monotonic.
            if (last.equals(anchor)) {
                return CursorPage.failed(PageStatus.DUPLICATE_CURSOR, "cursor did not advance");
            }
            next = cursors.issue(instanceId, scope, revision, last, nowMs);
        }
        return new CursorPage(PageStatus.OK, out, next, changed, null);
    }

    private List<Entry> sortedListing(String want) {
        return sortedListing(want, null);
    }

    private List<Entry> sortedListing(String want, Kind kind) {
        List<Entry> all = new ArrayList<>();
        for (Entry e : byId.values()) {
            if (e.core.equals(want) && e.cap.state() != KingCapabilityState.State.REJECTED
                    && (kind == null || e.kinds.contains(kind.name()))) all.add(e);
        }
        Collections.sort(all, new Comparator<Entry>() {
            @Override
            public int compare(Entry a, Entry b) {
                int c = Integer.compare(rank(a), rank(b));
                if (c != 0) return c;
                c = Integer.compare(a.failures, b.failures);
                if (c != 0) return c;
                c = Long.compare(b.lastValidatedAt, a.lastValidatedAt);
                if (c != 0) return c;
                return a.id.compareTo(b.id);
            }
        });
        return all;
    }

    private static int indexOf(List<Entry> all, String id) {
        for (int i = 0; i < all.size(); i++) {
            if (all.get(i).id.equals(id)) return i;
        }
        return -1;
    }

    private static int rank(Entry e) {
        KingCapabilityState.State s = e.cap.state();
        boolean selectable = (s == KingCapabilityState.State.VERIFIED || s == KingCapabilityState.State.RECOVERED)
                && !e.expired;
        return selectable ? 0 : 1;
    }

    /** Failover candidates for one core: the first page of selectable resources. Uses the stored endpoint. */
    public synchronized List<KingFailoverPlanner.Candidate> candidates(String core, int limit, long nowMs) {
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>();
        for (Selectable s : selectableResources(core, limit, nowMs)) out.add(s.candidate);
        return out;
    }

    /**
     * One batch of the selectable listing. {@code scanned} counts every listing entry the batch
     * examined (selectable or not), which is the unit the pipeline budgets; {@code nextCursor} is null
     * when the listing has ended.
     */
    public static final class SelectableBatch {
        public final List<Selectable> resources;
        public final String nextCursor;
        public final int scanned;

        SelectableBatch(List<Selectable> resources, String nextCursor, int scanned) {
            this.resources = Collections.unmodifiableList(new ArrayList<>(resources));
            this.nextCursor = nextCursor;
            this.scanned = scanned;
        }
    }

    /**
     * Next batch of selectable resources in listing order, starting after {@code cursor} (null for the
     * first batch). An unknown cursor is refused with IllegalArgumentException, never restarted.
     */
    public synchronized SelectableBatch selectableBatch(String core, String cursor, int limit, long nowMs) {
        Page p = page(core, cursor, limit);
        List<Selectable> out = new ArrayList<>();
        for (String id : p.resourceIds) {
            Entry e = byId.get(id);
            KingCapabilityState.State s = e.cap.state();
            if (!selectableAt(e, nowMs)) {
                continue;
            }
            out.add(new Selectable(e.id, KingFailoverPlanner.Candidate.create(e.raw, "", e.host,
                    Integer.toString(e.port), e.core)));
        }
        return new SelectableBatch(out, p.nextCursor, p.resourceIds.size());
    }

    /** Result of a signed-cursor selectable batch. Invalid cursors never restart the scan. */
    public static final class CheckedSelectableBatch {
        public final PageStatus status;
        public final List<Selectable> resources;
        public final String nextCursor;
        public final int scanned;
        public final boolean snapshotChanged;
        public final String reason;

        CheckedSelectableBatch(PageStatus status, List<Selectable> resources, String nextCursor,
                               int scanned, boolean snapshotChanged, String reason) {
            this.status = status;
            this.resources = Collections.unmodifiableList(new ArrayList<>(resources));
            this.nextCursor = nextCursor;
            this.scanned = scanned;
            this.snapshotChanged = snapshotChanged;
            this.reason = reason;
        }
    }

    /**
     * Resource-budgeted selectable scan using authenticated, registry-bound cursors.
     * The scan budget counts every examined listing entry, not only usable candidates.
     */
    public synchronized CheckedSelectableBatch selectableBatchChecked(
            String core, String token, int limit, long nowMs) {
        return selectableBatchChecked(core, token, limit, nowMs, null);
    }

    /** Returns only resources carrying the requested source kind, with a scope-bound signed cursor. */
    public synchronized CheckedSelectableBatch selectableBatchChecked(
            String core, String token, int limit, long nowMs, Kind kind) {
        CursorPage page = pageChecked(core, token, limit, nowMs, kind);
        if (page.status != PageStatus.OK) {
            return new CheckedSelectableBatch(page.status, new ArrayList<Selectable>(),
                    null, 0, false, page.reason);
        }
        List<Selectable> out = new ArrayList<>();
        for (String id : page.resourceIds) {
            Entry e = byId.get(id);
            if (selectableAt(e, nowMs)) {
                out.add(new Selectable(e.id, KingFailoverPlanner.Candidate.create(
                        e.raw, "", e.host, Integer.toString(e.port), e.core)));
            }
        }
        return new CheckedSelectableBatch(PageStatus.OK, out, page.nextCursor,
                page.resourceIds.size(), page.snapshotChanged, null);
    }

    /** Selectable resources (VERIFIED or RECOVERED, not expired) in listing order, with their candidates. */
    public synchronized List<Selectable> selectableResources(String core, int limit, long nowMs) {
        return selectableBatch(core, null, Math.max(1, Math.min(limit, MAX_PAGE)), nowMs).resources;
    }

    public synchronized Stats stats() {
        Stats s = new Stats();
        for (Entry e : byId.values()) {
            s.total++;
            s.duplicates = saturatedAdd(s.duplicates, e.duplicates);
            KingCapabilityState.State st = e.cap.state();
            if (st == KingCapabilityState.State.VERIFIED || st == KingCapabilityState.State.RECOVERED) s.verified++;
            else s.unverified++;
            if (st == KingCapabilityState.State.TEMPORARILY_FAILED || st == KingCapabilityState.State.RECOVERY_PENDING
                    || st == KingCapabilityState.State.REJECTED) s.failed++;
            if (e.expired) s.expired++;
            for (String k : e.kinds) bump(s.byKind, k);
            bump(s.byCore, e.core);
            bump(s.byProtocol, e.protocol);
        }
        return s;
    }

    /** Counts a source folder without exposing mutable registry entries. A null kind means all folders. */
    public synchronized FolderStats folderStats(String core, Kind kind, long nowMs) {
        if (core == null || core.trim().isEmpty() || nowMs < 0L) {
            throw new IllegalArgumentException("valid core and non-negative timestamp are required");
        }
        int total = 0, selectable = 0, verified = 0, unverified = 0, failed = 0, expired = 0;
        int discovered = 0, pending = 0, degraded = 0, temporary = 0, recovery = 0;
        for (Entry e : byId.values()) {
            if (!core.equals(e.core) || (kind != null && !e.kinds.contains(kind.name()))) continue;
            KingCapabilityState.State state = e.cap.state();
            if (state == KingCapabilityState.State.REJECTED) continue;
            total = saturatedAdd(total, 1);
            if (state == KingCapabilityState.State.VERIFIED || state == KingCapabilityState.State.RECOVERED) {
                verified = saturatedAdd(verified, 1);
            } else {
                unverified = saturatedAdd(unverified, 1);
            }
            switch (state) {
                case DISCOVERED: discovered = saturatedAdd(discovered, 1); break;
                case PENDING_VERIFICATION: pending = saturatedAdd(pending, 1); break;
                case DEGRADED: degraded = saturatedAdd(degraded, 1); break;
                case TEMPORARILY_FAILED:
                    temporary = saturatedAdd(temporary, 1);
                    failed = saturatedAdd(failed, 1);
                    break;
                case RECOVERY_PENDING:
                    recovery = saturatedAdd(recovery, 1);
                    failed = saturatedAdd(failed, 1);
                    break;
                default: break;
            }
            if (e.expired) expired = saturatedAdd(expired, 1);
            if (selectableAt(e, nowMs)) selectable = saturatedAdd(selectable, 1);
        }
        return new FolderStats(total, selectable, verified, unverified, failed, expired,
                discovered, pending, degraded, temporary, recovery);
    }

    /**
     * Captures all source-folder counts under one registry monitor. A caller never observes
     * ONLINE from one revision and OFFLINE/PERSONAL/SCANNER from a later concurrent revision.
     */
    public synchronized Map<Kind, FolderStats> folderHealth(String core, long nowMs) {
        if (core == null || core.trim().isEmpty() || nowMs < 0L) {
            throw new IllegalArgumentException("valid core and non-negative timestamp are required");
        }
        Map<Kind, FolderStats> snapshot = new java.util.EnumMap<>(Kind.class);
        for (Kind kind : Kind.values()) {
            snapshot.put(kind, folderStats(core, kind, nowMs));
        }
        return Collections.unmodifiableMap(snapshot);
    }

    private static int saturatedAdd(int left, int right) {
        if (right > 0 && left > Integer.MAX_VALUE - right) return Integer.MAX_VALUE;
        if (right < 0 && left < Integer.MIN_VALUE - right) return Integer.MIN_VALUE;
        return left + right;
    }

    private static void bump(Map<String, Integer> m, String k) {
        Integer v = m.get(k);
        m.put(k, v == null ? 1 : saturatedAdd(v, 1));
    }

    private boolean evictOne() {
        Entry victim = null;
        for (Entry e : byId.values()) {
            if (e.cap.state() == KingCapabilityState.State.REJECTED) {
                victim = e;
                break;
            }
        }
        // Expired sources are never evicted: they stay until verified again or explicitly rejected.
        if (victim == null) return false;
        remove(victim.id);
        return true;
    }

    private static String sourceLabel(Kind kind, String sourceId) {
        return kind.name().toLowerCase(Locale.ROOT) + ":" + (sourceId == null ? "" : sourceId);
    }

    // ---- persistence ----

    /**
     * Plaintext writer kept only for legacy fixtures in tests. Production code must persist through
     * KingSecureRegistryStore, which never writes plaintext. Do not call this from production code.
     */
    public synchronized void save(File file) throws IOException {
        if (file == null) throw new IOException("invalid registry file");
        File tmp = new File(file.getPath() + ".tmp");
        boolean staged = false;
        try {
            try (FileOutputStream out = new FileOutputStream(tmp);
                 BufferedWriter w = new BufferedWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
                // Stream deterministic records instead of constructing a second full-size
                // serialized copy of the registry in one StringBuilder.
                w.write(HEADER);
                w.newLine();
                List<Entry> ordered = new ArrayList<>(byId.values());
                Collections.sort(ordered, new Comparator<Entry>() {
                    @Override public int compare(Entry left, Entry right) {
                        return left.id.compareTo(right.id);
                    }
                });
                for (Entry entry : ordered) {
                    w.write(encode(entry));
                    w.newLine();
                }
                w.flush();
                // The rename is the commit point. Force the complete staged bytes to storage first.
                out.getFD().sync();
            }
            staged = true;
            KingAtomicFile.replace(tmp, file);
        } catch (IOException | RuntimeException ex) {
            // Keep a fully staged file when replacement fails: it is recoverable and may be retried.
            // A partial file from a failed write must never be mistaken for a valid checkpoint.
            if (!staged && tmp.exists()) tmp.delete();
            if (ex instanceof IOException) throw (IOException) ex;
            throw new IOException("registry save failed", ex);
        }
    }

    /** Loads a registry. A file with an unknown header is moved aside as .corrupt and the registry starts empty. */
    public static KingResourceRegistry load(File file, int[] skippedOut) throws IOException {
        if (file == null) throw new IOException("registry file is required");
        if (skippedOut == null || skippedOut.length == 0) {
            throw new IOException("skipped counter output is required");
        }
        if (!file.exists()) {
            skippedOut[0] = 0;
            return new KingResourceRegistry();
        }

        // Restore one record at a time. The previous whole-file byte buffer + String[]
        // duplicated the complete registry in memory and made large registries fail
        // long before the registry's actual addressable capacity was reached.
        KingResourceRegistry reg = new KingResourceRegistry();
        int skipped = 0;
        boolean validHeader;
        java.nio.charset.CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), decoder), 64 * 1024)) {
            String header = reader.readLine();
            validHeader = HEADER.equals(header);
            if (validHeader) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty()) continue;
                    try {
                        Entry decoded = decode(line);
                        long bytes = rawBytes(decoded);
                        if (reg.byId.containsKey(decoded.id)
                                || reg.byId.size() >= MAX_RESOURCES
                                || bytes < 0L || reg.totalRawBytes < 0L
                                || bytes > MAX_RAW_BYTES - reg.totalRawBytes) {
                            if (skipped < Integer.MAX_VALUE) skipped++;
                            continue;
                        }
                        reg.put(decoded);
                    } catch (RuntimeException ex) {
                        if (skipped < Integer.MAX_VALUE) skipped++;
                    }
                }
            }
        } catch (java.nio.charset.CharacterCodingException ex) {
            throw new IOException("registry file is not valid UTF-8", ex);
        }

        if (!validHeader) {
            File aside = new File(file.getPath() + ".corrupt");
            if (aside.exists() && !aside.delete()) throw new IOException("cannot replace corrupt copy");
            if (!file.renameTo(aside)) throw new IOException("cannot move corrupt registry aside");
            skippedOut[0] = 0;
            return new KingResourceRegistry();
        }
        skippedOut[0] = skipped;
        return reg;
    }

    /** Parses registry text. Throws IllegalArgumentException when the header is not a registry header. */
    public static KingResourceRegistry parse(String text, int[] skippedOut) {
        if (skippedOut == null || skippedOut.length == 0) {
            throw new IllegalArgumentException("skipped counter output is required");
        }
        if (text == null || !((text.startsWith(HEADER + "\n") || text.startsWith(HEADER + "\r\n") || text.equals(HEADER)))) {
            throw new IllegalArgumentException("not a registry");
        }
        KingResourceRegistry reg = new KingResourceRegistry();
        int skipped = 0;
        // Parse one persisted record at a time; split("\\n") would allocate an
        // additional array containing every line of a large registry.
        try (BufferedReader reader = new BufferedReader(new java.io.StringReader(text))) {
            String header = reader.readLine();
            if (!HEADER.equals(header)) throw new IllegalArgumentException("not a registry");
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty()) continue;
                try {
                    Entry decoded = decode(line);
                    long bytes = rawBytes(decoded);
                    if (reg.byId.containsKey(decoded.id)
                            || reg.byId.size() >= MAX_RESOURCES
                            || bytes < 0L || reg.totalRawBytes < 0L
                            || bytes > MAX_RAW_BYTES - reg.totalRawBytes) {
                        if (skipped < Integer.MAX_VALUE) skipped++;
                        continue;
                    }
                    reg.put(decoded);
                } catch (RuntimeException ex) {
                    if (skipped < Integer.MAX_VALUE) skipped++;
                }
            }
        } catch (IOException impossible) {
            throw new IllegalStateException("in-memory registry reader failed", impossible);
        }
        skippedOut[0] = skipped;
        return reg;
    }

    /** The whole registry as text: header plus one line per record. Round-trips through parse(). */
    public synchronized String serialize() {
        StringBuilder sb = new StringBuilder(HEADER).append('\n');
        // HashMap iteration order is not a persistence contract. Stable ordering makes
        // exports reproducible, minimizes diffs, and gives identical registries identical bytes.
        List<Entry> ordered = new ArrayList<>(byId.values());
        Collections.sort(ordered, new Comparator<Entry>() {
            @Override public int compare(Entry left, Entry right) {
                return left.id.compareTo(right.id);
            }
        });
        for (Entry e : ordered) sb.append(encode(e)).append('\n');
        return sb.toString();
    }

    public synchronized long totalRawBytes() {
        return totalRawBytes;
    }

    /** Merges a registry file into this one. Existing records win; the duplicate count is kept. */
    public synchronized int importFrom(File file) throws IOException {
        int[] skipped = new int[1];
        KingResourceRegistry other = load(file, skipped);
        List<Entry> additions = new ArrayList<>();
        long requiredBytes = 0L;
        boolean requiredBytesOverflow = false;
        for (Entry incoming : other.byId.values()) {
            if (byId.containsKey(incoming.id)) continue;
            additions.add(incoming);
            long incomingBytes = rawBytes(incoming);
            if (incomingBytes > Long.MAX_VALUE - requiredBytes) {
                requiredBytesOverflow = true;
                requiredBytes = Long.MAX_VALUE;
            } else if (!requiredBytesOverflow) {
                requiredBytes += incomingBytes;
            }
        }
        if ((long) byId.size() + additions.size() > MAX_RESOURCES
                || requiredBytesOverflow || requiredBytes < 0L
                || totalRawBytes < 0L || totalRawBytes > MAX_RAW_BYTES
                || requiredBytes > MAX_RAW_BYTES - totalRawBytes) {
            throw new IOException("registry import exceeds available capacity; no records were imported");
        }
        // Capacity is checked for the complete import before either new records or provenance
        // on existing records is changed. Publish one revision for the entire import transaction.
        boolean changed = false;
        for (Entry incoming : other.byId.values()) {
            Entry existing = byId.get(incoming.id);
            if (existing != null) {
                boolean merged = existing.duplicates < Integer.MAX_VALUE;
                if (merged) existing.duplicates++;
                merged |= existing.sources.addAll(incoming.sources);
                merged |= existing.kinds.addAll(incoming.kinds);
                for (String event : incoming.events) {
                    if (!existing.events.contains(event)) {
                        existing.event(event);
                        merged = true;
                    }
                }
                existing.event("import-merged");
                merged = true;
                changed |= merged;
            } else {
                byId.put(incoming.id, incoming);
                totalRawBytes += rawBytes(incoming);
                changed = true;
            }
        }
        if (changed) bumpRevision();
        return additions.size();
    }

    private String encode(Entry e) {
        StringBuilder src = new StringBuilder();
        for (String s : e.sources) {
            if (src.length() > 0) src.append(',');
            src.append(hex(s));
        }
        StringBuilder ev = new StringBuilder();
        for (String s : e.events) {
            if (ev.length() > 0) ev.append(',');
            ev.append(hex(s));
        }
        StringBuilder kinds = new StringBuilder();
        for (String kind : e.kinds) {
            if (kinds.length() > 0) kinds.append(',');
            kinds.append(kind);
        }
        return String.join("\t", hex(e.id), hex(e.fingerprint), e.core, e.protocol, hex(e.host),
                Integer.toString(e.port), hex(e.raw), src.toString(), ev.toString(),
                Long.toString(e.createdAt), Long.toString(e.lastValidatedAt), Long.toString(e.expiresAt),
                Long.toString(e.nextRetryAt), Integer.toString(e.failures), Integer.toString(e.duplicates),
                e.expired ? "1" : "0", e.cap.state().name(), kinds.toString());
    }

    private static Entry decode(String line) {
        String[] f = line.split("\t", -1);
        if (f.length != 17 && f.length != 18) throw new IllegalArgumentException("field count");
        Entry e = new Entry();
        e.id = unhex(f[0]);
        e.fingerprint = unhex(f[1]);
        e.core = KingCoreIds.requireCanonical(f[2]);
        e.protocol = KingConfigModel.Protocol.valueOf(f[3]).name();
        e.host = unhex(f[4]);
        e.port = Integer.parseInt(f[5]);
        e.raw = unhex(f[6]);
        if (!f[7].isEmpty()) {
            for (String encoded : f[7].split(",", -1)) {
                String source = unhex(encoded);
                if (source.isEmpty() || !e.sources.add(source)) throw new IllegalArgumentException("invalid or duplicate source");
            }
        }
        if (!f[8].isEmpty()) {
            for (String encoded : f[8].split(",", -1)) {
                String event = unhex(encoded);
                if (event.isEmpty() || e.events.size() >= MAX_EVENTS) throw new IllegalArgumentException("invalid event history");
                e.events.addLast(event);
            }
        }
        e.createdAt = Long.parseLong(f[9]);
        e.lastValidatedAt = Long.parseLong(f[10]);
        e.expiresAt = Long.parseLong(f[11]);
        e.nextRetryAt = Long.parseLong(f[12]);
        e.failures = Integer.parseInt(f[13]);
        e.duplicates = Integer.parseInt(f[14]);
        e.expired = "1".equals(f[15]);
        if (f.length == 18 && !f[17].isEmpty()) {
            for (String kind : f[17].split(",", -1)) {
                Kind.valueOf(kind);
                if (!e.kinds.add(kind)) throw new IllegalArgumentException("duplicate kind");
            }
        }
        if (e.id.isEmpty() || e.fingerprint.isEmpty() || e.host.isEmpty() || e.raw.isEmpty()
                || e.port < 1 || e.port > 65535 || e.createdAt < 0L || e.lastValidatedAt < 0L
                || e.expiresAt < 0L || e.nextRetryAt < 0L || e.failures < 0 || e.duplicates < 0
                || !("0".equals(f[15]) || "1".equals(f[15]))) {
            throw new IllegalArgumentException("invalid resource metadata");
        }
        KingConfigIntelligence.Analysis analysis = KingConfigIntelligence.analyze(e.raw);
        if (!analysis.valid() || !e.fingerprint.equals(analysis.model.fingerprint())
                || !e.protocol.equals(analysis.model.protocol.name()) || !e.host.equals(analysis.model.host)
                || e.port != analysis.model.port
                || !KingConfigIntelligence.compatibleCores(analysis.model.protocol).contains(e.core)) {
            throw new IllegalArgumentException("resource config mismatch");
        }
        e.cap = restore(KingCapabilityState.State.valueOf(f[16]), e);
        if (!e.id.equals(idOf(e.fingerprint, e.core))) throw new IllegalArgumentException("id does not match fingerprint");
        return e;
    }

    /**
     * Rebuilds the machine after a restart. VERIFIED and RECOVERED are never restored: they need fresh
     * evidence, so they come back as PENDING_VERIFICATION and the event log says so.
     */
    private static KingCapabilityState restore(KingCapabilityState.State saved, Entry e) {
        KingCapabilityState cap = new KingCapabilityState();
        switch (saved) {
            case DISCOVERED:
                return cap;
            case PENDING_VERIFICATION:
                cap.startVerification();
                return cap;
            case VERIFIED:
            case RECOVERED:
            case DEGRADED:
                cap.startVerification();
                e.event("reverify-after-restart");
                return cap;
            case TEMPORARILY_FAILED:
                cap.startVerification();
                cap.markTransientFailure("restored");
                return cap;
            case RECOVERY_PENDING:
                cap.startVerification();
                cap.markTransientFailure("restored");
                cap.scheduleRecovery();
                return cap;
            case REJECTED:
                cap.startVerification();
                cap.markInvalid("restored");
                return cap;
            default:
                throw new IllegalArgumentException("unknown state");
        }
    }

    private static String hex(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString();
    }

    private static String unhex(String s) {
        if (s.length() % 2 != 0) throw new IllegalArgumentException("odd hex");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            int hi = Character.digit(s.charAt(2 * i), 16);
            int lo = Character.digit(s.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("bad hex");
            b[i] = (byte) ((hi << 4) | lo);
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(b)).toString();
        } catch (java.nio.charset.CharacterCodingException ex) {
            throw new IllegalArgumentException("invalid UTF-8 in hex field", ex);
        }
    }
}
