package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.ToIntFunction;

/**
 * Pure failover planning extracted from KingVpnService (parseBackups, startFlow and
 * connectFrom). It has no Android, Flutter, thread, scheduler, socket or TUN
 * dependency. Behaviour is intentionally identical to the service pipeline:
 *
 *  1. Backups without a config are dropped; a blank backup core inherits the
 *     primary core; at most MAX_BACKUPS non-empty backups are accepted (in order).
 *  2. The plan starts with the primary candidate. Before each backup is considered,
 *     the plan is cut once it holds more than MAX_BACKUPS entries (so the total cap is
 *     MAX_BACKUPS + 1, as in the service). A backup is skipped when its (config, core)
 *     pair already exists in the plan. Same config with another core is allowed.
 *  3. Unknown core identities are kept in the plan, as the service does: the core
 *     registry rejects them at execution time, so they fail individually and the next
 *     candidate is tried. Planning itself never promotes an unknown name.
 *  4. A missing or empty primary config yields an empty plan (fail-closed).
 *
 * Inputs are never modified; outputs are new immutable lists.
 */
public final class KingFailoverPlanner {
    /** Must equal KingVpnService.MAX_BACKUPS. */
    public static final int MAX_BACKUPS = 8;

    private KingFailoverPlanner() {
        throw new AssertionError("no instances");
    }

    /** Immutable candidate; mirrors the service's Srv without any Android type. */
    public static final class Candidate {
        public final String config;
        public final String remark;
        public final String addr;
        public final String port;
        public final String coreId;

        private Candidate(String config, String remark, String addr, String port, String coreId) {
            this.config = config;
            this.remark = remark;
            this.addr = addr;
            this.port = port;
            this.coreId = coreId;
        }

        /** Primary or explicit candidate: core is normalized, blank core becomes xray. */
        public static Candidate create(String config, String remark, String addr, String port, String rawCoreId) {
            return new Candidate(nz(config), nz(remark), nz(addr), nz(port), KingCoreIds.normalize(rawCoreId));
        }

        /**
         * Backup candidate: a blank or missing core inherits {@code defaultCoreId}
         * (already normalized), exactly like parseBackups.
         */
        public static Candidate createBackup(String config, String remark, String addr, String port,
                                             String rawCoreId, String defaultCoreId) {
            String raw = rawCoreId == null ? "" : rawCoreId.trim();
            // Normalize the default too, so a null default can never leave coreId null (fail-closed to xray).
            String core = raw.isEmpty() ? KingCoreIds.normalize(defaultCoreId) : KingCoreIds.normalize(raw);
            return new Candidate(nz(config), nz(remark), nz(addr), nz(port), core);
        }

        public boolean hasConfig() {
            return config != null && !config.isEmpty();
        }

        public boolean isKnownCore() {
            return KingCoreIds.isCanonical(coreId);
        }

        public boolean samePair(Candidate other) {
            return other != null && config.equals(other.config) && coreId.equals(other.coreId);
        }

        private static String nz(String s) {
            return s == null ? "" : s;
        }
    }

    /**
     * Builds the ordered attempt plan. {@code backups} are considered in the given
     * order (the service orders them by score before calling this).
     */
    public static List<Candidate> plan(Candidate first, List<Candidate> backups) {
        List<Candidate> out = new ArrayList<>();
        if (first == null || !first.hasConfig()) return out; // fail-closed

        // Stage 1 (parseBackups): skip empty configs, accept at most MAX_BACKUPS.
        List<Candidate> accepted = new ArrayList<>();
        if (backups != null) {
            for (Candidate b : backups) {
                if (accepted.size() >= MAX_BACKUPS) break;
                if (b == null || !b.hasConfig()) continue;
                accepted.add(b);
            }
        }

        // Stage 2 (startFlow): cut once above the cap, dedupe by (config, core).
        out.add(first);
        for (Candidate b : accepted) {
            if (out.size() > MAX_BACKUPS) break;
            if (b.samePair(first)) continue;
            boolean duplicate = false;
            for (Candidate existing : out) {
                if (existing.samePair(b)) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) out.add(b);
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * Hard ceiling for a caller-supplied candidate window. The live service never uses a window; the
     * evidence pipeline does, and this bound keeps every caller's planning work finite.
     */
    public static final int MAX_WINDOW = 2000;

    /** Windowed plan: the ordered attempt list, and how many eligible backups the window excluded. */
    public static final class WindowedPlan {
        public final List<Candidate> ordered;
        /** Eligible backups (non-empty, not duplicates) that did not fit. Never silent. */
        public final int droppedByWindow;

        private WindowedPlan(List<Candidate> ordered, int droppedByWindow) {
            this.ordered = Collections.unmodifiableList(ordered);
            this.droppedByWindow = droppedByWindow;
        }
    }

    /**
     * Windowed planning for the evidence path. Same identity rules as {@link #plan}, but the backup
     * limit is explicit: every backup is considered in the given order, a duplicate never consumes a
     * window slot, and only eligible backups beyond {@code maxBackups} are dropped, counted in
     * {@code droppedByWindow}. {@link #plan} itself stays unchanged for the live service.
     */
    public static WindowedPlan planWindow(Candidate first, List<Candidate> backups, int maxBackups) {
        if (maxBackups < 1 || maxBackups > MAX_WINDOW) {
            throw new IllegalArgumentException("window 1.." + MAX_WINDOW);
        }
        List<Candidate> out = new ArrayList<>();
        if (first == null || !first.hasConfig()) return new WindowedPlan(out, 0); // fail-closed
        Candidate head = first;
        out.add(head);
        Set<String> seen = new HashSet<>();
        seen.add(pairKey(head));
        int accepted = 0;
        int dropped = 0;
        if (backups != null) {
            for (Candidate b : backups) {
                if (b == null || !b.hasConfig()) continue;
                if (!seen.add(pairKey(b))) continue; // duplicate: never consumes a slot
                if (accepted < maxBackups) {
                    out.add(b);
                    accepted++;
                } else {
                    dropped++;
                }
            }
        }
        return new WindowedPlan(out, dropped);
    }

    /** Identity used for deduplication; identical to KingFailoverSelection.keyOf. */
    private static String pairKey(Candidate c) {
        return c.config + "\u0000" + c.coreId;
    }

    /**
     * Attempt order used by connectFrom: starts at {@code startIdx} and wraps around,
     * visiting every index exactly once. Invalid input yields an empty order.
     */
    public static List<Integer> attemptOrder(int size, int startIdx) {
        List<Integer> order = new ArrayList<>();
        if (size <= 0 || startIdx < 0 || startIdx >= size) return order;
        for (int k = 0; k < size; k++) {
            order.add((startIdx + k) % size);
        }
        return Collections.unmodifiableList(order);
    }

    /**
     * Stable descending order by score, as sortByScoreDesc does. If the score function
     * throws, the original order is returned (the service keeps the order in that case).
     */
    public static List<Candidate> orderByScoreDesc(List<Candidate> in, ToIntFunction<Candidate> score) {
        List<Candidate> copy = new ArrayList<>(in == null ? Collections.<Candidate>emptyList() : in);
        try {
            copy.sort(Comparator.comparingInt(score).reversed());
        } catch (RuntimeException e) {
            return Collections.unmodifiableList(new ArrayList<>(in == null ? Collections.<Candidate>emptyList() : in));
        }
        return Collections.unmodifiableList(copy);
    }
}
