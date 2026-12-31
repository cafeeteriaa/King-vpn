package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * Per-stage work budget with real accounting. Each pipeline stage has its own ceiling; a charge that would exceed
 * the ceiling is refused (never partially applied), so the caller can stop cleanly and report the stage that was
 * exhausted. Public accounting operations are synchronized so accidental sharing cannot overspend a stage.
 */
public final class KingStageBudget {

    public enum Stage { SCAN, CANDIDATE, EVIDENCE, RECOVERY }

    /**
     * Suggested defaults. SCAN and CANDIDATE equal the pipeline's own limits (KingSelectionPipeline). RECOVERY is a
     * suggested per-drain work budget; drain() takes the budget as a parameter and does not apply this default. EVIDENCE
     * is charged once per planned candidate by KingSelectionPipeline.run when a budget is passed; exhaustion yields
     * BUDGET_EXHAUSTED and is never cached.
     */
    /** Hard ceiling for any single stage limit. */
    public static final int MAX_LIMIT = Integer.MAX_VALUE;
    public static final int DEFAULT_SCAN = KingResourceRegistry.MAX_RESOURCES;
    public static final int DEFAULT_CANDIDATE = MAX_LIMIT;
    public static final int DEFAULT_EVIDENCE = MAX_LIMIT;
    public static final int DEFAULT_RECOVERY = 50;

    private final Map<Stage, Integer> limits = new EnumMap<>(Stage.class);
    private final Map<Stage, Integer> used = new EnumMap<>(Stage.class);
    private final Map<Stage, Integer> refused = new EnumMap<>(Stage.class);

    public KingStageBudget() {
        this(DEFAULT_SCAN, DEFAULT_CANDIDATE, DEFAULT_EVIDENCE, DEFAULT_RECOVERY);
    }

    public KingStageBudget(int scan, int candidate, int evidence, int recovery) {
        set(Stage.SCAN, scan);
        set(Stage.CANDIDATE, candidate);
        set(Stage.EVIDENCE, evidence);
        set(Stage.RECOVERY, recovery);
        for (Stage s : Stage.values()) {
            used.put(s, 0);
            refused.put(s, 0);
        }
    }

    /** Saturating diagnostic counter: repeated refusals can never wrap into a negative value. */
    static int saturatingIncrement(int value) {
        return value == Integer.MAX_VALUE ? Integer.MAX_VALUE : value + 1;
    }

    private static void requireStage(Stage stage) {
        if (stage == null) throw new IllegalArgumentException("stage is required");
    }

    private void set(Stage s, int limit) {
        if (limit < 1 || limit > MAX_LIMIT) throw new IllegalArgumentException("stage limit 1.." + MAX_LIMIT);
        limits.put(s, limit);
    }

    /** Charges {@code n} units to the stage. Returns false, and charges nothing, when the ceiling would be exceeded. */
    public synchronized boolean tryCharge(Stage stage, int n) {
        requireStage(stage);
        if (n < 0) throw new IllegalArgumentException("non-negative amount is required");
        int current = used.get(stage);
        if ((long) current + n > limits.get(stage)) {
            refused.put(stage, saturatingIncrement(refused.get(stage)));
            return false;
        }
        used.put(stage, current + n);
        return true;
    }

    /**
     * Atomically reserves units across several stages. The reservation is all-or-nothing: if any stage
     * cannot accept its requested amount, no usage is changed and each exhausted stage records one refusal.
     * Missing stages and negative amounts are rejected before accounting begins.
     */
    public synchronized boolean tryChargeAll(Map<Stage, Integer> requested) {
        if (requested == null) throw new IllegalArgumentException("reservations are required");
        for (Map.Entry<Stage, Integer> entry : requested.entrySet()) {
            Stage stage = entry.getKey();
            Integer amount = entry.getValue();
            requireStage(stage);
            if (amount == null || amount < 0) {
                throw new IllegalArgumentException("reservation amounts must be non-negative");
            }
        }
        boolean accepted = true;
        for (Map.Entry<Stage, Integer> entry : requested.entrySet()) {
            Stage stage = entry.getKey();
            int amount = entry.getValue();
            if ((long) used.get(stage) + amount > limits.get(stage)) {
                refused.put(stage, saturatingIncrement(refused.get(stage)));
                accepted = false;
            }
        }
        if (!accepted) return false;
        for (Map.Entry<Stage, Integer> entry : requested.entrySet()) {
            Stage stage = entry.getKey();
            used.put(stage, used.get(stage) + entry.getValue());
        }
        return true;
    }

    /** Rolls back a multi-stage reservation atomically, rejecting the whole refund if any amount is invalid. */
    public synchronized void refundAll(Map<Stage, Integer> refunds) {
        if (refunds == null) throw new IllegalArgumentException("refunds are required");
        for (Map.Entry<Stage, Integer> entry : refunds.entrySet()) {
            Stage stage = entry.getKey();
            Integer amount = entry.getValue();
            requireStage(stage);
            if (amount == null || amount < 0 || amount > used.get(stage)) {
                throw new IllegalArgumentException("refund exceeds charged amount or is negative");
            }
        }
        for (Map.Entry<Stage, Integer> entry : refunds.entrySet()) {
            Stage stage = entry.getKey();
            used.put(stage, used.get(stage) - entry.getValue());
        }
    }

    /** Rolls back a charge when the operation could not actually start. */
    public synchronized void refund(Stage stage, int n) {
        if (stage == null || n < 0) throw new IllegalArgumentException("stage and non-negative amount are required");
        int current = used.get(stage);
        if (n > current) throw new IllegalArgumentException("refund exceeds charged amount");
        used.put(stage, current - n);
    }

    public synchronized int remaining(Stage stage) {
        requireStage(stage);
        return limits.get(stage) - used.get(stage);
    }

    public synchronized int limit(Stage stage) {
        requireStage(stage);
        return limits.get(stage);
    }

    public synchronized int used(Stage stage) {
        requireStage(stage);
        return used.get(stage);
    }

    /** Number of refused charges for the stage: how often the budget actually stopped work. */
    public synchronized int refusals(Stage stage) {
        requireStage(stage);
        return refused.get(stage);
    }

    /** Immutable point-in-time view of current usage, safe to publish to diagnostics consumers. */
    public synchronized Map<Stage, Integer> usageSnapshot() {
        return Collections.unmodifiableMap(new EnumMap<>(used));
    }

    /** Immutable point-in-time view of configured limits. */
    public synchronized Map<Stage, Integer> limitSnapshot() {
        return Collections.unmodifiableMap(new EnumMap<>(limits));
    }

    /** Immutable point-in-time view of refusal telemetry. */
    public synchronized Map<Stage, Integer> refusalSnapshot() {
        return Collections.unmodifiableMap(new EnumMap<>(refused));
    }

    /** Clears usage for a new run; limits and refusal counts are kept as observed history. */
    public synchronized void resetUsage() {
        for (Stage s : Stage.values()) used.put(s, 0);
    }
}
