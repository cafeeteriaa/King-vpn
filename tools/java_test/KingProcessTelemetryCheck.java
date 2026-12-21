package com.kingvpn.king_vpn;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/** Deterministic contract tests for the procfs telemetry sampler. */
public final class KingProcessTelemetryCheck {
    private static int checks;
    private static final String STATUS =
            "Name:\\tking\\nVmRSS:\\t  20480 kB\\nThreads:\\t12\\n";

    private static void check(boolean ok, String name) {
        checks++;
        if (!ok) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static String stat(long ticks) {
        // /proc/self/stat: fields 14 and 15 are utime= ticks, stime=0.
        return "1234 (king vpn) S 1 1 1 0 -1 4194560 100 0 0 0 " + ticks
                + " 0 0 0 20 0 12 0 1 0 1 0 0";
    }

    private static final class FakeReader implements KingProcessTelemetry.Reader {
        long ticks;
        String status = STATUS;
        String[] descriptors = new String[] {"0", "1", "2"};
        final Map<String, String> links = new HashMap<>();

        FakeReader(long ticks) {
            this.ticks = ticks;
            links.put("/proc/self/fd/0", "/dev/null");
            // fd 1 deliberately vanishes between list() and readlink().
            links.put("/proc/self/fd/2", "socket:[12345]");
        }

        @Override public String read(String path) throws IOException {
            if ("/proc/self/stat".equals(path)) return stat(ticks);
            if ("/proc/self/status".equals(path)) return status;
            throw new IOException("unexpected path: " + path);
        }

        @Override public String[] list(String path) {
            return "/proc/self/fd".equals(path) ? descriptors : null;
        }

        @Override public String readLink(String path) {
            return links.get(path);
        }
    }

    public static void main(String[] args) {
        FakeReader reader = new FakeReader(800L);
        KingProcessTelemetry telemetry = new KingProcessTelemetry();

        KingProcessTelemetry.Snapshot first = telemetry.sample(reader, 1_000L, 100L);
        check(first.observedAtMs == 1_000L, "first sample timestamp");
        check(first.cpuPercent == KingProcStats.INVALID, "first CPU sample has no rate baseline");
        check(first.rssKb == 20_480L && first.threadCount == 12L, "RSS and thread counters parsed");
        check(first.openFdCount == 2L && first.socketFdCount == 1L,
                "descriptor race is skipped and socket descriptors are counted");

        reader.ticks = 900L;
        KingProcessTelemetry.Snapshot second = telemetry.sample(reader, 2_000L, 100L);
        check(Math.abs(second.cpuPercent - 100.0) < 0.0001, "CPU rate computed from consecutive samples");

        // A non-monotonic timestamp is invalid and must not replace the previous CPU baseline.
        reader.ticks = 950L;
        KingProcessTelemetry.Snapshot regressed = telemetry.sample(reader, 1_500L, 100L);
        check(regressed.cpuPercent == KingProcStats.INVALID && regressed.rssKb == KingProcStats.INVALID,
                "clock regression returns invalid measurements");

        reader.ticks = 1_000L;
        KingProcessTelemetry.Snapshot recovered = telemetry.sample(reader, 3_000L, 100L);
        check(Math.abs(recovered.cpuPercent - 100.0) < 0.0001,
                "clock recovery retains last monotonic baseline");

        reader.status = "Name:\\tking\\nVmRSS:\\tbad kB\\nThreads:\\tnope\\n";
        reader.descriptors = null;
        KingProcessTelemetry.Snapshot malformed = telemetry.sample(reader, 4_000L, 100L);
        check(malformed.rssKb == KingProcStats.INVALID && malformed.threadCount == KingProcStats.INVALID,
                "malformed proc status stays invalid");
        check(malformed.openFdCount == KingProcStats.INVALID && malformed.socketFdCount == KingProcStats.INVALID,
                "unavailable descriptor listing stays invalid");

        KingProcessTelemetry.Snapshot noReader = telemetry.sample(null, 5_000L, 100L);
        check(noReader.cpuPercent == KingProcStats.INVALID && noReader.rssKb == KingProcStats.INVALID,
                "missing reader never reports false zero values");

        System.out.println("KingProcessTelemetryCheck OK: " + checks + " checks");
    }
}
