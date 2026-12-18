package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.File;
import java.io.IOException;

/**
 * Process-scoped CPU/RSS/thread/file-descriptor sampler. It reports only values read from this process's procfs
 * counters; missing permissions, malformed counters and the first CPU sample stay invalid.
 */
public final class KingProcessTelemetry {
    public interface Reader {
        String read(String path) throws IOException;
        /** Returns directory entry names, or null when the directory cannot be inspected. */
        default String[] list(String path) throws IOException { return null; }
        /** Returns the symlink target for a procfs descriptor, or null when unavailable. */
        default String readLink(String path) throws IOException { return null; }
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

        @Override public String[] list(String path) {
            return new File(path).list();
        }
    };

    public static final class Snapshot {
        public final long observedAtMs;
        public final double cpuPercent;
        public final long rssKb;
        public final long threadCount;
        /** Point-in-time count of numeric entries under /proc/self/fd; may be unavailable. */
        public final long openFdCount;
        /** Number of this process's descriptors whose procfs target is socket:[inode]. */
        public final long socketFdCount;

        Snapshot(long observedAtMs, double cpuPercent, long rssKb, long threadCount,
                 long openFdCount, long socketFdCount) {
            this.observedAtMs = observedAtMs;
            this.cpuPercent = cpuPercent;
            this.rssKb = rssKb;
            this.threadCount = threadCount;
            this.openFdCount = openFdCount;
            this.socketFdCount = socketFdCount;
        }

        public static Snapshot empty() {
            return new Snapshot(0L, KingProcStats.INVALID, KingProcStats.INVALID,
                    KingProcStats.INVALID, KingProcStats.INVALID, KingProcStats.INVALID);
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
            latest = new Snapshot(Math.max(0L, nowMs), KingProcStats.INVALID, KingProcStats.INVALID,
                    KingProcStats.INVALID, KingProcStats.INVALID, KingProcStats.INVALID);
            return latest;
        }
        long ticks = KingProcStats.INVALID;
        long rss = KingProcStats.INVALID;
        long threads = KingProcStats.INVALID;
        long openFds = KingProcStats.INVALID;
        long sockets = KingProcStats.INVALID;
        try { ticks = KingProcStats.cpuTicks(reader.read("/proc/self/stat")); }
        catch (IOException | RuntimeException ignored) { /* unavailable is not zero */ }
        try {
            String status = reader.read("/proc/self/status");
            rss = KingProcStats.vmRssKb(status);
            threads = KingProcStats.threadCount(status);
        } catch (IOException | RuntimeException ignored) { /* unavailable is not zero */ }
        try {
            String[] descriptors = reader.list("/proc/self/fd");
            openFds = KingProcStats.openFdCount(descriptors);
            sockets = socketFdCount(reader, descriptors);
        } catch (IOException | RuntimeException ignored) { /* unavailable is not zero */ }

        double cpu = KingProcStats.INVALID;
        if (ticks >= 0L && previousTicks >= 0L && previousAtMs > 0L && nowMs > previousAtMs) {
            cpu = KingProcStats.cpuPercent(previousTicks, ticks, nowMs - previousAtMs, ticksPerSecond);
        }
        if (ticks >= 0L) {
            previousTicks = ticks;
            previousAtMs = nowMs;
        }
        latest = new Snapshot(nowMs, cpu, rss, threads, openFds, sockets);
        return latest;
    }

    private static long socketFdCount(Reader reader, String[] descriptors) throws IOException {
        if (reader == null || KingProcStats.openFdCount(descriptors) < 0L) return KingProcStats.INVALID;
        long sockets = 0L;
        for (String descriptor : descriptors) {
            String target = reader.readLink("/proc/self/fd/" + descriptor);
            if (target == null || target.isEmpty()) return KingProcStats.INVALID;
            if (target.startsWith("socket:[") && target.endsWith("]")) {
                String inode = target.substring("socket:[".length(), target.length() - 1);
                if (inode.isEmpty()) return KingProcStats.INVALID;
                for (int i = 0; i < inode.length(); i++) {
                    char c = inode.charAt(i);
                    if (c < '0' || c > '9') return KingProcStats.INVALID;
                }
                sockets++;
            }
        }
        return sockets;
    }

    public synchronized Snapshot latest() { return latest; }
}
