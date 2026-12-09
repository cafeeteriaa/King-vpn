package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Turns a window of fresh runs into the values the ranker uses. Each metric returns null when the
 * window does not hold enough data. Null means "not measured", never "good".
 * Throughput and stability use only successful runs with a long enough transfer.
 */
final class KingTransportAnalyzers {

    private KingTransportAnalyzers() {}

    /** Median download throughput in Mbps, or null. */
    static Double throughputMbps(List<KingTransportMeasurement> window) {
        List<Double> values = throughputSamples(window);
        return values.isEmpty() ? null : median(values);
    }

    /** Median latency over successful runs, or null when fewer than MIN_LATENCY_RUNS exist. */
    static Double latencyMs(List<KingTransportMeasurement> window) {
        List<Double> values = new ArrayList<>();
        for (KingTransportMeasurement m : window) {
            if (m.failure == KingTransportMeasurement.Failure.NONE && !Double.isNaN(m.latencyMs)) {
                values.add(m.latencyMs);
            }
        }
        return values.size() < KingEvidencePolicy.MIN_LATENCY_RUNS ? null : median(values);
    }

    /** Packet loss in percent over all probes, or null when fewer than MIN_LOSS_PROBES were sent. */
    static Double lossPct(List<KingTransportMeasurement> window) {
        long sent = 0L;
        long lost = 0L;
        for (KingTransportMeasurement m : window) {
            sent += m.probesSent;
            lost += m.probesLost;
        }
        if (sent < KingEvidencePolicy.MIN_LOSS_PROBES) {
            return null;
        }
        return lost * 100.0 / sent;
    }

    /** 1 minus the coefficient of variation of throughput, clamped to [0, 1], or null. */
    static Double stability(List<KingTransportMeasurement> window) {
        List<Double> values = throughputSamples(window);
        if (values.size() < KingEvidencePolicy.MIN_STABILITY_RUNS) {
            return null;
        }
        double mean = 0.0;
        for (double v : values) {
            mean += v;
        }
        mean /= values.size();
        if (mean <= 0.0) {
            return null;
        }
        double variance = 0.0;
        for (double v : values) {
            variance += (v - mean) * (v - mean);
        }
        variance /= values.size();
        double cv = Math.sqrt(variance) / mean;
        return Math.max(0.0, 1.0 - Math.min(1.0, cv));
    }

    static List<Double> throughputSamples(List<KingTransportMeasurement> window) {
        List<Double> values = new ArrayList<>();
        for (KingTransportMeasurement m : window) {
            if (m.failure != KingTransportMeasurement.Failure.NONE) {
                continue;
            }
            if (m.transferBytes < KingEvidencePolicy.MIN_TRANSFER_BYTES || m.transferNanos <= 0L) {
                continue;
            }
            double seconds = m.transferNanos / 1e9;
            values.add(m.transferBytes * 8.0 / seconds / 1e6);
        }
        return values;
    }

    static double median(List<Double> values) {
        List<Double> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        int n = sorted.size();
        if (n % 2 == 1) {
            return sorted.get(n / 2);
        }
        return (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2.0;
    }
}
