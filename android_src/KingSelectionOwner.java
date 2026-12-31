package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The one owner of the selection chain: KingResourceRegistry, KingEvidenceRepository, KingSelectionPipeline and
 * KingSelectionGate. Nothing else in production constructs these, so there is one cache, one revision counter and
 * one place where a stage budget is created.
 *
 * Data path: the start payload from Dart (the same JSON list the service already receives as EXTRA_BACKUPS) is
 * parsed by {@link #ingest}; explicit sourceKind/sourceId metadata is retained, while legacy entries default to
 * ONLINE. Every entry starts DISCOVERED. Only the verification
 * path (KingResourceRegistry.markVerified with real evidence) makes a resource VERIFIED, so until that path runs,
 * the pipeline returns EMPTY and the gate hands back the legacy order unchanged.
 *
 * The gate is off by default. {@link #choose} returns the legacy order as-is while it is off, and on any non-OK
 * pipeline status. Each choose call gets a fresh budget unless the caller supplies one, so budgets are never shared.
 * No threads, timers or schedulers are created here. Pure Java: it does not touch Android.
 */
public final class KingSelectionOwner {

    /** Registry page size used by the pipeline scan. */
    public static final int SCAN_BATCH = 500;

    public static final class IngestResult {
        public final int accepted;
        public final int merged;
        public final int rejected;
        public final List<String> reasons;

        IngestResult(int accepted, int merged, int rejected, List<String> reasons) {
            this.accepted = accepted;
            this.merged = merged;
            this.rejected = rejected;
            this.reasons = java.util.Collections.unmodifiableList(
                    new ArrayList<>(reasons));
        }
    }

    private final KingResourceRegistry registry;
    private final KingEvidenceRepository evidence;
    private final KingSelectionPipeline pipeline;
    private final KingSelectionGate gate;
    private final KingResourceVerifier verifier;

    public KingSelectionOwner(boolean enabled) {
        this(new KingResourceRegistry(), new KingEvidenceRepository(), enabled);
    }

    public KingSelectionOwner(KingResourceRegistry registry, KingEvidenceRepository evidence, boolean enabled) {
        if (registry == null || evidence == null) throw new IllegalArgumentException("registry and evidence are required");
        this.registry = registry;
        this.evidence = evidence;
        this.pipeline = new KingSelectionPipeline(registry, evidence);
        this.gate = new KingSelectionGate(pipeline, evidence, enabled);
        this.verifier = new KingResourceVerifier(registry, evidence);
    }

    public boolean isEnabled() {
        return gate.isEnabled();
    }

    public void setEnabled(boolean value) {
        gate.setEnabled(value);
    }

    public KingResourceRegistry registry() {
        return registry;
    }

    public KingEvidenceRepository evidence() {
        return evidence;
    }

    /**
     * Records an immutable measurement through the single owner of selection evidence.
     * Keeping this write here ensures the pipeline cache observes the repository revision.
     */
    public void recordMeasurement(KingTransportMeasurement measurement) {
        if (measurement == null) throw new IllegalArgumentException("measurement is required");
        evidence.record(measurement);
    }

    /** Records a prevalidated batch atomically through the single evidence owner. */
    public void recordMeasurements(List<KingTransportMeasurement> measurements) {
        evidence.recordAll(measurements);
    }

    /** Returns a detached, fresh evidence snapshot for one config/core/run tuple. */
    public List<KingTransportMeasurement> evidenceForRun(
            String config, String core, String runId, long nowMs) {
        return java.util.Collections.unmodifiableList(
                evidence.windowForRun(config, core, runId, nowMs));
    }

    /**
     * Parses a start payload and registers its entries. The payload is validated completely before the first
     * registry change: a malformed payload, a non-list or an entry without a config is refused
     * and leaves the registry untouched. Entries the registry itself rejects are counted, not silently dropped.
     */
    public synchronized IngestResult ingest(String payloadJson, String defaultCore, long nowMs) {
        if (payloadJson == null || payloadJson.isEmpty()) {
            return new IngestResult(0, 0, 0, new ArrayList<String>());
        }

        // First pass validates every entry before the registry is touched. The parser
        // materializes one entry at a time, so payload size no longer implies a second
        // payload-sized object tree in memory.
        KingJsonParser.visitArray(payloadJson, item -> validateIngestItem(item, defaultCore));

        final int[] counts = new int[3];
        final List<String> reasons = new ArrayList<>();
        KingJsonParser.visitArray(payloadJson, item -> {
            Map<?, ?> entry = (Map<?, ?>) item;
            String config = (String) entry.get("config");
            Object core = entry.get("coreId");
            String coreText = core instanceof String && !((String) core).trim().isEmpty()
                    ? (String) core : defaultCore;
            KingResourceRegistry.Kind kind = KingResourceRegistry.Kind.ONLINE;
            Object kindValue = entry.get("sourceKind");
            if (kindValue instanceof String) {
                kind = KingResourceRegistry.Kind.valueOf(((String) kindValue).trim().toUpperCase(Locale.ROOT));
            }
            Object sourceValue = entry.get("sourceId");
            String source = sourceValue == null ? "start-payload" : (String) sourceValue;
            KingResourceRegistry.AddResult result =
                    registry.add(config, coreText, kind, source, nowMs);
            switch (result.status) {
                case ADDED:
                    counts[0] = incrementSaturated(counts[0]);
                    break;
                case DUPLICATE_MERGED:
                    counts[1] = incrementSaturated(counts[1]);
                    break;
                default:
                    counts[2] = incrementSaturated(counts[2]);
                    reasons.add(result.status.name()
                            + (result.issues.isEmpty() ? "" : ":" + result.issues.get(0)));
                    break;
            }
        });
        return new IngestResult(counts[0], counts[1], counts[2], reasons);
    }

    private static int incrementSaturated(int value) {\n        return value == Integer.MAX_VALUE ? Integer.MAX_VALUE : value + 1;\n    }\n\n    private static void validateIngestItem(Object item, String defaultCore) {
        if (!(item instanceof Map)) {
            throw new IllegalArgumentException("payload entry must be an object");
        }
        Map<?, ?> entry = (Map<?, ?>) item;
        Object config = entry.get("config");
        if (!(config instanceof String) || ((String) config).isEmpty()) {
            throw new IllegalArgumentException("payload entry without config");
        }
        // Preserve the legacy contract: an explicitly supplied coreId must be a string.
        // Missing/blank strings continue to use defaultCore during ingestion.
        Object coreValue = entry.get("coreId");
        if (coreValue != null && !(coreValue instanceof String)) {
            throw new IllegalArgumentException("invalid coreId");
        }
        String requestedCore = coreValue instanceof String
                && !((String) coreValue).trim().isEmpty()
                ? (String) coreValue : defaultCore;
        // Validate the effective core during the non-mutating pass. Otherwise a bad
        // defaultCore could throw halfway through the second pass after earlier entries
        // have already been committed to the registry.
        KingCoreIds.requireCanonical(requestedCore);
        Object kindValue = entry.get("sourceKind");
        if (kindValue != null) {
            if (!(kindValue instanceof String) || ((String) kindValue).trim().isEmpty()) {
                throw new IllegalArgumentException("invalid sourceKind");
            }
            try {
                KingResourceRegistry.Kind.valueOf(((String) kindValue).trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException unknownKind) {
                throw new IllegalArgumentException("unknown sourceKind");
            }
        }
        Object sourceValue = entry.get("sourceId");
        String source = sourceValue == null ? "start-payload"
                : (sourceValue instanceof String ? (String) sourceValue : null);
        if (source == null || source.getBytes(StandardCharsets.UTF_8).length > 4096) {
            throw new IllegalArgumentException("invalid sourceId");
        }
    }

    /**
     * The only production entry to verification. Runs the evidence gate for one resource and returns its outcome.
     * Nothing here is scheduled: the caller decides when to verify.
     */
    public KingResourceVerifier.Outcome verify(String resourceId, String core, long nowMs,
                                               KingResourceVerifier.Cancellation cancel, KingStageBudget budget) {
        KingStageBudget run = budget != null ? budget : new KingStageBudget();
        return verifier.verify(resourceId, core, nowMs, cancel, run);
    }

    /** Run-bound verification: the verdict is decided only by evidence carrying {@code runId}. */
    public KingResourceVerifier.Outcome verify(String resourceId, String core, String runId, long nowMs,
                                               KingResourceVerifier.Cancellation cancel, KingStageBudget budget) {
        KingStageBudget run = budget != null ? budget : new KingStageBudget();
        return verifier.verify(resourceId, core, runId, nowMs, cancel, run);
    }

    /**
     * Reads a bounded, authenticated continuation page from the single owned registry.
     * Invalid, expired, cross-registry or tampered cursors fail closed; callers must not
     * restart from the first page after a non-OK result.
     */
    public KingResourceRegistry.CheckedSelectableBatch selectableBatchChecked(
            String core, String cursor, int scanLimit, long nowMs) {
        if (nowMs < 0L) {
            return new KingResourceRegistry.CheckedSelectableBatch(
                    KingResourceRegistry.PageStatus.INVALID_TIMESTAMP,
                    new ArrayList<KingResourceRegistry.Selectable>(), null, 0, false,
                    "INVALID_TIMESTAMP");
        }
        return registry.selectableBatchChecked(core, cursor, scanLimit, nowMs);
    }

    /** Read-only source-folder counts from the same registry owner used for paging and selection. */
    public KingResourceRegistry.FolderStats folderStats(
            String core, KingResourceRegistry.Kind kind, long nowMs) {
        if (nowMs < 0L) throw new IllegalArgumentException("timestamp must be non-negative");
        return registry.folderStats(core, kind, nowMs);
    }


    /**
     * Atomic read-only health view for every source folder. All counts come from the
     * same registry owner, and callers receive an immutable enum-keyed snapshot.
     */
    public Map<KingResourceRegistry.Kind, KingResourceRegistry.FolderStats> folderHealth(
            String core, long nowMs) {
        return registry.folderHealth(core, nowMs);
    }

    /** Convenience entry point for source-folder resource browsing. */
    public KingResourceRegistry.CheckedSelectableBatch onlineResources(
            String core, String cursor, int scanLimit, long nowMs) {
        return selectableBatchChecked(core, cursor, scanLimit, nowMs, KingResourceRegistry.Kind.ONLINE);
    }

    public KingResourceRegistry.CheckedSelectableBatch offlineResources(
            String core, String cursor, int scanLimit, long nowMs) {
        return selectableBatchChecked(core, cursor, scanLimit, nowMs, KingResourceRegistry.Kind.OFFLINE);
    }

    public KingResourceRegistry.CheckedSelectableBatch personalResources(
            String core, String cursor, int scanLimit, long nowMs) {
        return selectableBatchChecked(core, cursor, scanLimit, nowMs, KingResourceRegistry.Kind.PERSONAL);
    }

    public KingResourceRegistry.CheckedSelectableBatch scannerResources(
            String core, String cursor, int scanLimit, long nowMs) {
        return selectableBatchChecked(core, cursor, scanLimit, nowMs, KingResourceRegistry.Kind.SCANNER);
    }

    /** Kind-scoped resource browsing for ONLINE, OFFLINE, PERSONAL or SCANNER folders. */
    public KingResourceRegistry.CheckedSelectableBatch selectableBatchChecked(
            String core, String cursor, int scanLimit, long nowMs, KingResourceRegistry.Kind kind) {
        if (nowMs < 0L) {
            return new KingResourceRegistry.CheckedSelectableBatch(
                    KingResourceRegistry.PageStatus.INVALID_TIMESTAMP,
                    new ArrayList<KingResourceRegistry.Selectable>(), null, 0, false,
                    "INVALID_TIMESTAMP");
        }
        if (kind == null) {
            return selectableBatchChecked(core, cursor, scanLimit, nowMs);
        }
        return registry.selectableBatchChecked(core, cursor, scanLimit, nowMs, kind);
    }

    /**
     * Chooses the order for a start. The legacy order comes back unchanged when the gate is off, when the pipeline
     * is not OK, or when no candidate is eligible. The budget is charged on the real evidence path. Pass null for a
     * fresh default budget for this call.
     */
    public KingSelectionGate.Decision choose(String core, long nowMs, KingSelectionPipeline.Cancellation cancel,
                                             List<KingFailoverPlanner.Candidate> legacyOrder,
                                             KingStageBudget budget) {
        KingStageBudget run = budget != null ? budget : new KingStageBudget();
        return gate.choose(core, SCAN_BATCH, nowMs, cancel, legacyOrder, run);
    }

    /**
     * Chooses using evidence tied to the current execution run. Previous-run evidence
     * cannot authorize a candidate; all existing choose overloads retain their behavior.
     */
    public KingSelectionGate.Decision chooseRunBound(
            String core, String runId, long nowMs, KingSelectionPipeline.Cancellation cancel,
            List<KingFailoverPlanner.Candidate> legacyOrder, KingStageBudget budget) {
        KingStageBudget run = budget != null ? budget : new KingStageBudget();
        return gate.chooseRunBound(core, SCAN_BATCH, nowMs, cancel, legacyOrder, run, runId);
    }

    /**
     * Read-only snapshot of the one owned selection pipeline. This does not execute selection,
     * enable the gate, or change the legacy fallback path.
     */
    public Map<String, Object> selectionDiagnosticsSnapshot() {
        return pipeline.diagnosticsSnapshot();
    }

    /** Read-only gate decisions and fallback telemetry; never activates the gate. */
    public Map<String, Object> selectionGateDiagnosticsSnapshot() {
        return gate.diagnosticsSnapshot();
    }
}