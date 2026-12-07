package com.kingvpn.king_vpn;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Session 31: shadow comparison reports divergence accurately and never leaks identifiers into its log line. */
public final class KingShadowSelectionCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        List<String> a = Arrays.asList("res-a", "res-b", "res-c");

        KingShadowSelectionComparator.Report same = KingShadowSelectionComparator.compare(a, a);
        check(same.available && same.identical() && same.firstDifference == -1, "identical orders are identical");
        check(same.onlyLegacy == 0 && same.onlyProposed == 0, "identical orders have no set differences");

        KingShadowSelectionComparator.Report swapped = KingShadowSelectionComparator.compare(
                a, Arrays.asList("res-a", "res-c", "res-b"));
        check(!swapped.identical() && swapped.firstDifference == 1, "a swap is reported at index 1");
        check(swapped.onlyLegacy == 0 && swapped.onlyProposed == 0, "a pure reorder has no set difference");

        KingShadowSelectionComparator.Report shorter = KingShadowSelectionComparator.compare(
                a, Arrays.asList("res-a", "res-b"));
        check(shorter.firstDifference == 2 && shorter.onlyLegacy == 1, "a shorter proposal differs at the end and misses one id");

        KingShadowSelectionComparator.Report extra = KingShadowSelectionComparator.compare(
                Arrays.asList("res-a"), Arrays.asList("res-a", "res-z"));
        check(extra.firstDifference == 1 && extra.onlyProposed == 1, "an extra proposed id is reported");

        KingShadowSelectionComparator.Report nullInput = KingShadowSelectionComparator.compare(null, a);
        check(!nullInput.available && !nullInput.identical(), "a null input is unavailable, never identical");
        check(!KingShadowSelectionComparator.compare(Arrays.asList("x", null), a).available,
                "a null entry is unavailable");

        check(KingShadowSelectionComparator.compare(Collections.<String>emptyList(), Collections.<String>emptyList()).identical(),
                "two empty orders are identical");

        // The log line carries counts and an index only.
        String line = KingShadowSelectionComparator.compare(
                Arrays.asList("res-secret-1"), Arrays.asList("res-secret-2")).logLine();
        check(!line.contains("res-secret"), "the log line never contains a resource id");
        check(line.startsWith("shadow selection: legacy=1 proposed=1 identical=false"), "the log line names counts and identity");

        System.out.println("OK KingShadowSelectionCheck " + checks + " checks");
    }
}
