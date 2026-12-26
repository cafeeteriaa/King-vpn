package com.kingvpn.king_vpn;

/** Contract checks for KingProcStats: valid fixtures, malformed input, and rate math. */
public final class KingProcStatsCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        // Valid stat line: utime=500, stime=300 (fields 14 and 15).
        String stat = "1234 (king) vpn) S 1 1 1 0 -1 4194560 100 0 0 0 500 300 0 0 20 0 10 0 1 0 1 0 0";
        check(KingProcStats.cpuTicks(stat) == 800L, "utime+stime from fields 14 and 15");
        // comm with spaces and parentheses must not shift the fields.
        String tricky = "42 (a b (c)) R 1 1 1 0 -1 0 0 0 0 0 7 9 0 0 20 0 1 0 1 0 0";
        check(KingProcStats.cpuTicks(tricky) == 16L, "comm containing parentheses does not shift fields");
        check(KingProcStats.cpuTicks("1 (x) S 1 2") == KingProcStats.INVALID, "too few fields is invalid");
        check(KingProcStats.cpuTicks("1 x S 1 2 3") == KingProcStats.INVALID, "missing ')' is invalid");
        check(KingProcStats.cpuTicks("") == KingProcStats.INVALID, "empty stat is invalid");
        check(KingProcStats.cpuTicks(null) == KingProcStats.INVALID, "null stat is invalid");
        String nonNumeric = "1 (x) S 1 1 1 0 -1 0 0 0 0 0 abc 9 0 0 20 0 1 0 1 0 0";
        check(KingProcStats.cpuTicks(nonNumeric) == KingProcStats.INVALID,
                "non-numeric utime is INVALID, never zero");
        String negative = "1 (x) S 1 1 1 0 -1 0 0 0 0 0 -5 9 0 0 20 0 1 0 1 0 0";
        check(KingProcStats.cpuTicks(negative) == KingProcStats.INVALID, "negative tick is invalid");
        String overflow = "1 (x) S 1 1 1 0 -1 0 0 0 0 0 9223372036854775807 1 0 0 20 0 1 0 1 0 0";
        check(KingProcStats.cpuTicks(overflow) == KingProcStats.INVALID,
                "utime plus stime overflow is invalid, never a negative counter");

        // VmRSS parsing.
        String status = "Name:\tking\nVmPeak:\t  30000 kB\nVmRSS:\t  20480 kB\nVmSize:\t 100 kB\n";
        check(KingProcStats.vmRssKb(status) == 20480L, "VmRSS parsed in kB");
        check(KingProcStats.vmRssKb("Name:\tking\n") == KingProcStats.INVALID, "missing VmRSS is invalid");
        check(KingProcStats.vmRssKb("VmRSS:\t  abc kB\n") == KingProcStats.INVALID, "non-numeric VmRSS invalid");
        check(KingProcStats.vmRssKb("VmRSS:\t  20480 MB\n") == KingProcStats.INVALID, "unexpected unit invalid");
        check(KingProcStats.vmRssKb(null) == KingProcStats.INVALID, "null status is invalid");
        check(KingProcStats.threadCount("Name:\tking\nThreads:\t 7\n") == 7L,
                "thread count parsed from proc status");
        check(KingProcStats.threadCount("Name:\tking\nThreads:\t nope\n") == KingProcStats.INVALID,
                "malformed thread count is invalid");
        check(KingProcStats.openFdCount(new String[]{"0", "1", "2", "7"}) == 4L,
                "numeric proc fd entries are counted");
        check(KingProcStats.openFdCount(new String[]{"0", "bad"}) == KingProcStats.INVALID,
                "malformed fd listing is invalid");
        check(KingProcStats.openFdCount(null) == KingProcStats.INVALID,
                "unreadable fd listing is invalid");

        // CPU percent from two samples.
        // 100 ticks at 100 ticks/s = 1 CPU-second over 10 s wall time = 10%.
        check(Math.abs(KingProcStats.cpuPercent(0, 100, 10_000, 100) - 10.0) < 1e-9,
                "1 cpu-second over 10 s is 10 percent");
        check(KingProcStats.cpuPercent(500, 100, 10_000, 100) == KingProcStats.INVALID,
                "counter going backwards is invalid, not zero");
        check(KingProcStats.cpuPercent(-1, 100, 10_000, 100) == KingProcStats.INVALID, "invalid prev sample");
        check(KingProcStats.cpuPercent(0, 100, 0, 100) == KingProcStats.INVALID, "zero interval invalid");
        check(KingProcStats.cpuPercent(0, 100, 10_000, 0) == KingProcStats.INVALID, "zero tick rate invalid");

        // Live telemetry: first CPU sample is unknown, the next is calculated from real tick deltas.
        final java.util.Map<String, String> proc = new java.util.HashMap<>();
        proc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1 0 0");
        proc.put("/proc/self/status", "Name:\tking\nVmRSS:\t  4096 kB\nThreads:\t 3\n");
        KingProcessTelemetry.Reader reader = new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException {
                String value = proc.get(path);
                if (value == null) throw new java.io.IOException("missing " + path);
                return value;
            }
            @Override public String[] list(String path) throws java.io.IOException {
                if (!"/proc/self/fd".equals(path)) throw new java.io.IOException("unexpected " + path);
                return new String[]{"0", "1", "2", "3"};
            }
            @Override public String readLink(String path) throws java.io.IOException {
                if (path.endsWith("/0")) return "socket:[101]";
                if (path.endsWith("/1")) return "pipe:[102]";
                if (path.endsWith("/2")) return "/dev/null";
                if (path.endsWith("/3")) return "anon_inode:[eventfd]";
                throw new java.io.IOException("unexpected " + path);
            }
        };
        KingProcessTelemetry telemetry = new KingProcessTelemetry();
        KingProcessTelemetry.Snapshot first = telemetry.sample(reader, 1000L, 100L);
        check(first.cpuPercent == KingProcStats.INVALID, "first CPU sample has no fabricated rate");
        check(first.rssKb == 4096L && first.observedAtMs == 1000L, "RSS and observation time are exposed");
        check(first.threadCount == 3L, "process thread count is exposed");
        check(first.openFdCount == 4L, "process open FD count is exposed");
        check(first.socketFdCount == 1L, "process socket descriptors are counted separately");
        KingProcessTelemetry.Reader racingReader = new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException {
                String value = proc.get(path);
                if (value == null) throw new java.io.IOException("missing " + path);
                return value;
            }
            @Override public String[] list(String path) {
                return new String[]{"0", "1", "2"};
            }
            @Override public String readLink(String path) {
                if (path.endsWith("/0")) return "socket:[201]";
                if (path.endsWith("/1")) return null; // closed after list(), before readlink()
                if (path.endsWith("/2")) return "/dev/null";
                return null;
            }
        };
        KingProcessTelemetry.Snapshot raced = new KingProcessTelemetry().sample(racingReader, 30000L, 100L);
        check(raced.openFdCount == 2L && raced.socketFdCount == 1L,
                "descriptor closing during enumeration is skipped without invalidating live counts");
        proc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 150 100 0 0 20 0 1 0 1 0 0");
        KingProcessTelemetry.Snapshot second = telemetry.sample(reader, 11000L, 100L);
        check(Math.abs(second.cpuPercent - 10.0) < 1e-9, "CPU rate uses actual elapsed interval and tick frequency");
        check(second.rssKb == 4096L, "RSS remains available on subsequent samples");
        check(second.threadCount == 3L && second.openFdCount == 4L,
                "thread and FD counts remain available on subsequent samples");
        KingProcessTelemetry.Snapshot invalid = telemetry.sample(new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException { throw new java.io.IOException("denied"); }
        }, 12000L, 100L);
        check(invalid.cpuPercent == KingProcStats.INVALID && invalid.rssKb == KingProcStats.INVALID,
                "proc access failure is represented as unavailable, never zero");
        check(invalid.threadCount == KingProcStats.INVALID && invalid.openFdCount == KingProcStats.INVALID,
                "unreadable thread and FD data remain unavailable, never zero");
        check(invalid.socketFdCount == KingProcStats.INVALID,
                "unreadable socket descriptor targets remain unavailable, never zero");

        // Duplicate and out-of-order timestamps must not replace the last good baseline.
        proc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 250 0 0 0 20 0 1 0 1 0 0");
        KingProcessTelemetry.Snapshot outOfOrder = telemetry.sample(reader, 9000L, 100L);
        check(outOfOrder.cpuPercent == KingProcStats.INVALID,
                "out-of-order sample has no CPU rate");
        check(telemetry.latest().observedAtMs == 12000L,
                "out-of-order sample cannot roll back the latest published diagnostic snapshot");
        proc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 300 0 0 0 20 0 1 0 1 0 0");
        KingProcessTelemetry.Snapshot duplicate = telemetry.sample(reader, 11000L, 100L);
        check(duplicate.cpuPercent == KingProcStats.INVALID,
                "duplicate timestamp has no CPU rate");
        proc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 350 0 0 0 20 0 1 0 1 0 0");
        KingProcessTelemetry.Snapshot recovered = telemetry.sample(reader, 21000L, 100L);
        check(Math.abs(recovered.cpuPercent - 10.0) < 1e-9,
                "valid sample recovers from timestamp regression without baseline rewind");

        // Malformed descriptor targets must invalidate both descriptor metrics rather than
        // being silently counted as ordinary files or accepted as socket inodes.
        KingProcessTelemetry.Reader malformedSocket = new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException {
                String value = proc.get(path);
                if (value == null) throw new java.io.IOException("missing " + path);
                return value;
            }
            @Override public String[] list(String path) { return new String[]{"0"}; }
            @Override public String readLink(String path) { return "socket:[not-a-number]"; }
        };
        KingProcessTelemetry.Snapshot malformedSocketSnapshot =
                new KingProcessTelemetry().sample(malformedSocket, 40000L, 100L);
        check(malformedSocketSnapshot.openFdCount == KingProcStats.INVALID
                        && malformedSocketSnapshot.socketFdCount == KingProcStats.INVALID,
                "malformed socket inode invalidates descriptor metrics");

        KingProcessTelemetry.Reader emptyTarget = new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException {
                String value = proc.get(path);
                if (value == null) throw new java.io.IOException("missing " + path);
                return value;
            }
            @Override public String[] list(String path) { return new String[]{"0"}; }
            @Override public String readLink(String path) { return ""; }
        };
        KingProcessTelemetry.Snapshot emptyTargetSnapshot =
                new KingProcessTelemetry().sample(emptyTarget, 41000L, 100L);
        check(emptyTargetSnapshot.openFdCount == KingProcStats.INVALID
                        && emptyTargetSnapshot.socketFdCount == KingProcStats.INVALID,
                "empty descriptor target is not misreported as an open non-socket");

        // A bad CPU sample must not rewind the baseline or prevent a later valid rate.
        final java.util.Map<String, String> recoveryProc = new java.util.HashMap<>();
        recoveryProc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 10 0 0 0 20 0 1 0 1 0 0");
        recoveryProc.put("/proc/self/status", "VmRSS:\t 100 kB\nThreads:\t 2\n");
        KingProcessTelemetry.Reader recoveryReader = new KingProcessTelemetry.Reader() {
            @Override public String read(String path) throws java.io.IOException {
                String value = recoveryProc.get(path);
                if (value == null) throw new java.io.IOException("missing " + path);
                return value;
            }
            @Override public String[] list(String path) { return new String[0]; }
        };
        KingProcessTelemetry recoveryTelemetry = new KingProcessTelemetry();
        recoveryTelemetry.sample(recoveryReader, 1000L, 100L);
        recoveryProc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 20 0 0 0 20 0 1 0 1 0 0");
        recoveryTelemetry.sample(recoveryReader, 500L, 100L);
        recoveryProc.put("/proc/self/stat", "1 (king) S 1 1 1 0 -1 0 0 0 0 0 110 0 0 0 20 0 1 0 1 0 0");
        KingProcessTelemetry.Snapshot afterClockRecovery =
                recoveryTelemetry.sample(recoveryReader, 11000L, 100L);
        check(Math.abs(afterClockRecovery.cpuPercent - 10.0) < 1e-9,
                "clock regression does not rewind the last valid CPU baseline");

        System.out.println("KingProcStatsCheck: " + checks + " assertions passed");
    }
}
