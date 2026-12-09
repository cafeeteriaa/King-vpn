package com.kingvpn.king_vpn;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Compares the live selection order with a proposed order, in Shadow Mode. It only reports. The live order is
 * never changed by a result of this class.
 *
 * The log line carries counts and an index only: no resource id, config, address or remark, so it is safe to log.
 * Pure Java, no I/O.
 */
public final class KingShadowSelectionComparator {

    public static final class Report {
        public final boolean available;
        public final int legacyCount;
        public final int proposedCount;
        /** Index of the first position where the two orders differ; -1 when they are identical. */
        public final int firstDifference;
        /** Resource ids present only in the live order. */
        public final int onlyLegacy;
        /** Resource ids present only in the proposed order. */
        public final int onlyProposed;
        private final String reason;

        Report(boolean available, int legacyCount, int proposedCount, int firstDifference,
               int onlyLegacy, int onlyProposed, String reason) {
            this.available = available;
            this.legacyCount = legacyCount;
            this.proposedCount = proposedCount;
            this.firstDifference = firstDifference;
            this.onlyLegacy = onlyLegacy;
            this.onlyProposed = onlyProposed;
            this.reason = reason;
        }

        public boolean identical() {
            return available && firstDifference < 0;
        }

        public String logLine() {
            if (!available) return "shadow selection: unavailable (" + reason + ")";
            return "shadow selection: legacy=" + legacyCount + " proposed=" + proposedCount
                    + " identical=" + identical()
                    + " first_difference=" + (firstDifference < 0 ? "none" : String.valueOf(firstDifference))
                    + " only_legacy=" + onlyLegacy + " only_proposed=" + onlyProposed;
        }
    }

    private KingShadowSelectionComparator() {
        throw new AssertionError("no instances");
    }

    public static Report compare(List<String> legacy, List<String> proposed) {
        if (legacy == null || proposed == null) {
            return new Report(false, 0, 0, -1, 0, 0, "null input");
        }
        for (String id : legacy) if (id == null) return new Report(false, 0, 0, -1, 0, 0, "null entry");
        for (String id : proposed) if (id == null) return new Report(false, 0, 0, -1, 0, 0, "null entry");

        int n = Math.min(legacy.size(), proposed.size());
        int first = -1;
        for (int i = 0; i < n; i++) {
            if (!legacy.get(i).equals(proposed.get(i))) {
                first = i;
                break;
            }
        }
        if (first < 0 && legacy.size() != proposed.size()) first = n;

        Set<String> legacySet = new HashSet<>(legacy);
        Set<String> proposedSet = new HashSet<>(proposed);
        int onlyLegacy = 0;
        for (String id : legacySet) if (!proposedSet.contains(id)) onlyLegacy++;
        int onlyProposed = 0;
        for (String id : proposedSet) if (!legacySet.contains(id)) onlyProposed++;

        return new Report(true, legacy.size(), proposed.size(), first, onlyLegacy, onlyProposed, null);
    }
}
