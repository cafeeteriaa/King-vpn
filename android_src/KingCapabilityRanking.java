package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Joins a capability's verification state with server measurements.
 * Only candidates whose capability is VERIFIED or RECOVERED and whose measurements are usable
 * may be chosen. Other non-rejected candidates follow the eligible ones for diagnostics only.
 * REJECTED candidates are never returned. This class reads states and never triggers transitions.
 * Pure Java: no Android types, no threads, no I/O.
 */
public final class KingCapabilityRanking {

    private KingCapabilityRanking() {}

    public static final class Entry {
        public final KingServerRanker.Sample sample;
        public final KingCapabilityState.State state;

        /** The state is copied by value at construction; null means DISCOVERED. */
        public Entry(KingServerRanker.Sample sample, KingCapabilityState.State state) {
            if (sample == null) {
                throw new IllegalArgumentException("sample is required");
            }
            this.sample = sample;
            this.state = state == null ? KingCapabilityState.State.DISCOVERED : state;
        }
    }

    static boolean isVerified(KingCapabilityState.State s) {
        return s == KingCapabilityState.State.VERIFIED || s == KingCapabilityState.State.RECOVERED;
    }

    public static boolean isEligible(Entry e) {
        return isVerified(e.state) && KingServerRanker.isUsable(e.sample);
    }

    /**
     * A transport measured as failed ranks below candidates that were never measured. A failed run carries no
     * throughput, so the state is also checked: a temporary failure or a pending recovery means an attempt failed,
     * which is never the same as an unmeasured candidate.
     */
    static boolean knownBroken(Entry e) {
        if (e.sample.throughputMbps != null && !e.sample.transportOk) return true;
        return e.state == KingCapabilityState.State.TEMPORARILY_FAILED
                || e.state == KingCapabilityState.State.RECOVERY_PENDING;
    }

    /** Order of non-eligible candidates for diagnostics. Lower comes first. */
    static int fallbackPriority(KingCapabilityState.State s) {
        switch (s) {
            case VERIFIED:
            case RECOVERED:
                return 0;
            case DEGRADED:
                return 1;
            case RECOVERY_PENDING:
                return 2;
            case TEMPORARILY_FAILED:
                return 3;
            case PENDING_VERIFICATION:
                return 4;
            case DISCOVERED:
                return 5;
            case REJECTED:
                return 6;
            default:
                throw new IllegalStateException("unhandled state " + s);
        }
    }

    /** Eligible candidates first in ranking order, then the rest. REJECTED candidates are omitted. */
    public static List<Entry> rank(List<Entry> entries) {
        if (entries == null) {
            throw new IllegalArgumentException("entries is null");
        }
        List<Entry> eligible = new ArrayList<>();
        List<Entry> fallback = new ArrayList<>();
        for (Entry e : entries) {
            if (e == null) {
                throw new IllegalArgumentException("null entry");
            }
            if (e.state == KingCapabilityState.State.REJECTED) {
                continue;
            }
            if (isEligible(e)) {
                eligible.add(e);
            } else {
                fallback.add(e);
            }
        }
        Collections.sort(eligible, (a, b) -> KingServerRanker.compare(a.sample, b.sample));
        Collections.sort(fallback, (a, b) -> {
            int broken = Boolean.compare(knownBroken(a), knownBroken(b));
            if (broken != 0) return broken;
            int p = Integer.compare(fallbackPriority(a.state), fallbackPriority(b.state));
            return p != 0 ? p : KingServerRanker.compare(a.sample, b.sample);
        });
        List<Entry> out = new ArrayList<>(eligible.size() + fallback.size());
        out.addAll(eligible);
        out.addAll(fallback);
        return Collections.unmodifiableList(out);
    }

    /** Best eligible candidate, or null. A fallback candidate is never returned here. */
    public static Entry best(List<Entry> entries) {
        for (Entry e : rank(entries)) {
            if (isEligible(e)) {
                return e;
            }
        }
        return null;
    }
}
