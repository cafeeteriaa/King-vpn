package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Ranks measured server candidates in the fixed King priority order:
 * 1 real throughput, 2 download and upload, 3 latency, 4 packet loss,
 * 5 stability, 6 IPv4/IPv6 availability, 7 DNS quality, 8 transport reliability.
 * Latency is consulted only after throughput, so ping alone never selects a server.
 * A candidate is usable only with a transport that passed and a positive measured throughput;
 * unusable candidates always rank after usable ones. Unmeasured values rank below measured ones.
 * Pure Java: no Android types, no threads, no I/O. Input lists are never modified.
 */
public final class KingServerRanker {

    private KingServerRanker() {}

    public static final class Sample {
        public final String id;
        public final Double throughputMbps;
        public final Double downMbps;
        public final Double upMbps;
        public final Double latencyMs;
        public final Double lossPct;
        public final Double stability;
        public final boolean ipv4Ok;
        public final boolean ipv6Ok;
        public final boolean dnsOk;
        public final boolean transportOk;

        public Sample(String id, Double throughputMbps, Double downMbps, Double upMbps,
                      Double latencyMs, Double lossPct, Double stability,
                      boolean ipv4Ok, boolean ipv6Ok, boolean dnsOk, boolean transportOk) {
            if (id == null || id.trim().isEmpty()) {
                throw new IllegalArgumentException("id is required");
            }
            this.id = id;
            this.throughputMbps = checkRange("throughputMbps", throughputMbps, Double.MAX_VALUE);
            this.downMbps = checkRange("downMbps", downMbps, Double.MAX_VALUE);
            this.upMbps = checkRange("upMbps", upMbps, Double.MAX_VALUE);
            this.latencyMs = checkRange("latencyMs", latencyMs, Double.MAX_VALUE);
            this.lossPct = checkRange("lossPct", lossPct, 100.0);
            this.stability = checkRange("stability", stability, 1.0);
            this.ipv4Ok = ipv4Ok;
            this.ipv6Ok = ipv6Ok;
            this.dnsOk = dnsOk;
            this.transportOk = transportOk;
        }

        private static Double checkRange(String name, Double value, double max) {
            if (value == null) {
                return null;
            }
            if (Double.isNaN(value) || Double.isInfinite(value) || value < 0.0 || value > max) {
                throw new IllegalArgumentException(name + " out of range: " + value);
            }
            return value;
        }
    }

    public static boolean isUsable(Sample s) {
        return s.transportOk && s.throughputMbps != null && s.throughputMbps > 0.0;
    }

    /** Higher is better; unmeasured sorts lowest. */
    static double hi(Double v) {
        return v == null ? Double.NEGATIVE_INFINITY : v;
    }

    /** Lower is better; unmeasured sorts highest. */
    static double lo(Double v) {
        return v == null ? Double.POSITIVE_INFINITY : v;
    }

    static int families(Sample s) {
        return (s.ipv4Ok ? 1 : 0) + (s.ipv6Ok ? 1 : 0);
    }

    /** Negative when a ranks before b, positive when after, zero only for equal ids. */
    public static int compare(Sample a, Sample b) {
        boolean ua = isUsable(a);
        boolean ub = isUsable(b);
        if (ua != ub) {
            return ua ? -1 : 1;
        }
        int c;
        c = Double.compare(hi(b.throughputMbps), hi(a.throughputMbps));
        if (c != 0) return c;
        c = Double.compare(hi(b.downMbps), hi(a.downMbps));
        if (c != 0) return c;
        c = Double.compare(hi(b.upMbps), hi(a.upMbps));
        if (c != 0) return c;
        c = Double.compare(lo(a.latencyMs), lo(b.latencyMs));
        if (c != 0) return c;
        c = Double.compare(lo(a.lossPct), lo(b.lossPct));
        if (c != 0) return c;
        c = Double.compare(hi(b.stability), hi(a.stability));
        if (c != 0) return c;
        c = Integer.compare(families(b), families(a));
        if (c != 0) return c;
        c = Boolean.compare(b.dnsOk, a.dnsOk);
        if (c != 0) return c;
        c = Boolean.compare(b.transportOk, a.transportOk);
        if (c != 0) return c;
        return a.id.compareTo(b.id);
    }

    /** Returns an unmodifiable, sorted copy. The input list is left untouched. */
    public static List<Sample> rank(List<Sample> candidates) {
        if (candidates == null) {
            throw new IllegalArgumentException("candidates is null");
        }
        List<Sample> out = new ArrayList<>(candidates.size());
        for (Sample s : candidates) {
            if (s == null) {
                throw new IllegalArgumentException("null candidate");
            }
            out.add(s);
        }
        Collections.sort(out, KingServerRanker::compare);
        return Collections.unmodifiableList(out);
    }

    /** Highest-ranked usable candidate, or null when none is usable. */
    public static Sample best(List<Sample> candidates) {
        for (Sample s : rank(candidates)) {
            if (isUsable(s)) {
                return s;
            }
        }
        return null;
    }
}
