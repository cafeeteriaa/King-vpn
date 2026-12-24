package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The one owner of the selection chain: KingResourceRegistry, KingEvidenceRepository, KingSelectionPipeline and
 * KingSelectionGate. Nothing else in production constructs these, so there is one cache, one revision counter and
 * one place where a stage budget is created.
 *
 * Data path: the start payload from Dart (the same JSON list the service already receives as EXTRA_BACKUPS) is
 * parsed by {@link #ingest}, and each entry becomes an ONLINE resource that starts DISCOVERED. Only the verification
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
            this.reasons = java.util.Collections.unmodifiableList(reasons);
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
     * Parses a start payload and registers its entries. The payload is validated completely before the first
     * registry change: a malformed payload, a non-list, an oversized list or an entry without a config is refused
     * and leaves the registry untouched. Entries the registry itself rejects are counted, not silently dropped.
     */
    public synchronized IngestResult ingest(String payloadJson, String defaultCore, long nowMs) {
        return ingest(payloadJson, defaultCore, KingResourceRegistry.Kind.ONLINE, nowMs);
    }

    /**
     * Source-aware ingestion. Existing callers retain ONLINE as their default; payload entries may explicitly
     * declare sourceKind (ONLINE, OFFLINE, PERSONAL or SCANNER). All source metadata is validated before the
     * first registry mutation, so a malformed later entry cannot partially ingest an earlier one.
     */
    public synchronized IngestResult ingest(String payloadJson, String defaultCore,
                                            KingResourceRegistry.Kind defaultKind, long nowMs) {
        if (defaultKind == null) throw new IllegalArgumentException("default source kind is required");
        if (payloadJson == null || payloadJson.isEmpty()) {
            return new IngestResult(0, 0, 0, new ArrayList<String>());
        }
        Object parsed = KingJsonParser.parse(payloadJson); // throws IllegalArgumentException: nothing changed yet
        if (!(parsed instanceof List)) throw new IllegalArgumentException("payload must be a json list");
        List<?> items = (List<?>) parsed;
        List<String> configs = new ArrayList<>(items.size());
        List<String> cores = new ArrayList<>(items.size());
        List<KingResourceRegistry.Kind> kinds = new ArrayList<>(items.size());
        List<String> sourceIds = new ArrayList<>(items.size());
        for (Object o : items) {
            if (!(o instanceof Map)) throw new IllegalArgumentException("payload entry must be an object");
            Map<?, ?> m = (Map<?, ?>) o;
            Object cfg = m.get("config");
            if (!(cfg instanceof String) || ((String) cfg).isEmpty()) {
                throw new IllegalArgumentException("payload entry without config");
            }
            Object core = m.get("coreId");
            if (core != null && !(core instanceof String)) {
                throw new IllegalArgumentException("payload coreId must be a string");
            }
            String coreText = core instanceof String && !((String) core).trim().isEmpty()
                    ? (String) core : defaultCore;
            Object sourceKind = m.get("sourceKind");
            KingResourceRegistry.Kind kind = defaultKind;
            if (sourceKind != null) {
                if (!(sourceKind instanceof String) || ((String) sourceKind).trim().isEmpty()) {
                    throw new IllegalArgumentException("payload sourceKind must be a non-empty string");
                }
                try {
                    kind = KingResourceRegistry.Kind.valueOf(((String) sourceKind).trim().toUpperCase(java.util.Locale.ROOT));
                } catch (IllegalArgumentException unknownKind) {
                    throw new IllegalArgumentException("unsupported payload sourceKind: " + sourceKind);
                }
            }
            Object sourceId = m.get("sourceId");
            if (sourceId != null && !(sourceId instanceof String)) {
                throw new IllegalArgumentException("payload sourceId must be a string");
            }
            String sourceText = sourceId == null ? "start-payload" : (String) sourceId;
            if (isBlankSourceId(sourceText)) {
                throw new IllegalArgumentException("payload sourceId must not be blank");
            }
            if (sourceText.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 4096) {
                throw new IllegalArgumentException("payload sourceId exceeds 4096 UTF-8 bytes");
            }
            configs.add((String) cfg);
            cores.add(coreText);
            kinds.add(kind);
            sourceIds.add(sourceText);
        }

        // Preflight semantic core compatibility for the entire batch. Registry.add() reports
        // ordinary malformed configs as per-entry rejections, but an incompatible explicit
        // core is a payload-level error: allowing it to be discovered after earlier adds would
        // leave a partially ingested start payload.
        for (int i = 0; i < configs.size(); i++) {
            KingConfigIntelligence.Analysis analysis = KingConfigIntelligence.analyze(configs.get(i));
            if (!analysis.valid() || cores.get(i) == null) continue;
            String wantedCore = KingCoreIds.normalize(cores.get(i));
            if (!KingConfigIntelligence.compatibleCores(analysis.model.protocol).contains(wantedCore)) {
                throw new IllegalArgumentException("payload coreId " + wantedCore
                        + " is incompatible with config protocol " + analysis.model.protocol.name());
            }
        }

        int accepted = 0;
        int merged = 0;
        int rejected = 0;
        List<String> reasons = new ArrayList<>();
        for (int i = 0; i < configs.size(); i++) {
            KingResourceRegistry.AddResult r =
                    registry.add(configs.get(i), cores.get(i), kinds.get(i), sourceIds.get(i), nowMs);
            switch (r.status) {
                case ADDED:
                    accepted++;
                    break;
                case DUPLICATE_MERGED:
                    merged++;
                    break;
                default:
                    rejected++;
                    reasons.add(r.status.name() + (r.issues.isEmpty() ? "" : ":" + r.issues.get(0)));
                    break;
            }
        }
        return new IngestResult(accepted, merged, rejected, reasons);
    }

    private static boolean isBlankSourceId(String value) {
        if (value.isEmpty()) return true;
        for (int offset = 0; offset < value.length();) {
            int cp = value.codePointAt(offset);
            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) return false;
            offset += Character.charCount(cp);
        }
        return true;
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
}
