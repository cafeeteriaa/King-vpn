package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

/**
 * Process-scoped CPU/RSS sampler. It reports only values read from this process's procfs
 * counters; missing permissions, malformed counters and the first CPU sample stay invalid.
 */
public final class KingProcessTelemetry {
    public interface Reader {
        String read(String path) throws IOException;
    }

    public static final Reader SYSTEM_READER = new Reader() {
        @Override public String read(String path) throws IOException {
            StringBuilder out = new StringBuilder();
            try (BufferedReader in = new BufferedReader(new FileReader(path))) {
                String line;
                while ((line = in.readLine()) != null) out.append(line).append('\n');
            }
            return out.toString();
        }
    };

    public static final class Snapshot {
        public final long observedAtMs;
        public final double cpuPercent;
        public final long rssKb;

        Snapshot(long observedAtMs, double cpuPercent, long rssKb) {
            this.observedAtMs = observedAtMs;
            this.cpuPercent = cpuPercent;
            this.rssKb = rssKb;
        }

        public static Snapshot empty() {
            return new Snapshot(0L, KingProcStats.INVALID, KingProcStats.INVALID);
        }
    }

    private long previousTicks = KingProcStats.INVALID;
    private long previousAtMs = KingProcStats.INVALID;
    private Snapshot latest = Snapshot.empty();

    public synchronized Snapshot sample(Reader reader, long nowMs, long ticksPerSecond) {
        // A clock regression or duplicate timestamp cannot produce a meaningful rate.
        // Keep the last good baseline: accepting an older timestamp would rewind it and
        // poison the next CPU delta even after the clock becomes monotonic again.
        if (reader == null || nowMs <= 0L ||
                (previousAtMs > 0L && nowMs <= previousAtMs)) {
            latest = new Snapshot(Math.max(0L, nowMs), KingProcStats.INVALID, KingProcStats.INVALID);
            return latest;
        }
        long ticks = KingProcStats.INVALID;
        long rss = KingProcStats.INVALID;
        try { ticks = KingProcStats.cpuTicks(reader.read("/proc/self/stat")); }
        catch (IOException | RuntimeException ignored) { /* unavailable is not zero */ }
        try { rss = KingProcStats.vmRssKb(reader.read("/proc/self/status")); }
        catch (IOException | RuntimeException ignored) { /* unavailable is not zero */ }

        double cpu = KingProcStats.INVALID;
        if (ticks >= 0L && previousTicks >= 0L && previousAtMs > 0L && nowMs > previousAtMs) {
            cpu = KingProcStats.cpuPercent(previousTicks, ticks, nowMs - previousAtMs, ticksPerSecond);
        }
        if (ticks >= 0L) {
            previousTicks = ticks;
            previousAtMs = nowMs;
        }
        latest = new Snapshot(nowMs, cpu, rss);
        return latest;
    }

    public synchronized Snapshot latest() { return latest; }
}
