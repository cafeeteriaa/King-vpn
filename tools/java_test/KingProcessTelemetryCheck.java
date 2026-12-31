package com.kingvpn.king_vpn;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

public final class KingProcessTelemetryCheck {
    private static int assertions = 0;

    private static void check(boolean value, String message) {
        assertions++;
        if (!value) throw new AssertionError(message);
    }

    private static final class Fixture implements KingProcessTelemetry.Reader {
        final Map<String, String> files = new HashMap<>();
        String[] descriptors = new String[] {"0", "1", "2"};
        final Map<String, String> links = new HashMap<>();

        @Override public String read(String path) throws IOException {
            if (!files.containsKey(path)) throw new IOException("missing " + path);
            return files.get(path);
        }
        @Override public String[] list(String path) { return descriptors; }
        @Override public String readLink(String path) { return links.get(path); }
    }

    private static String stat(long user, long system) {
        String[] fields = new String[] {
            "S", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
            Long.toString(user), Long.toString(system)
        };
        return "77 (king vpn worker (x)) " + String.join(" ", fields);
    }

    public static void main(String[] args) {
        Fixture f = new Fixture();
        f.files.put("/proc/self/stat", stat(100, 50));
        f.files.put("/proc/self/status", "Name:\tkingvpn\nVmRSS:\t512 kB\nVmSize:\t4096 kB\nVmHWM:\t768 kB\nVmSwap:\t32 kB\nThreads:\t7\n");
        f.links.put("/proc/self/fd/0", "/dev/null");
        f.links.put("/proc/self/fd/1", "socket:[12345]");
        f.links.put("/proc/self/fd/2", "/dev/ashmem");

        KingProcessTelemetry telemetry = new KingProcessTelemetry();
        KingProcessTelemetry.Snapshot first = telemetry.sample(f, 1000L, 100L);
        check(first.cpuPercent == KingProcStats.INVALID, "first CPU sample must be invalid");
        check(first.cpuIntervalMs == KingProcStats.INVALID, "first CPU interval must be invalid");
        check(first.rssKb == 512L, "RSS parsed");
        check(first.virtualSizeKb == 4096L, "virtual address-space size parsed");
        check(first.peakRssKb == 768L, "peak resident memory parsed");
        check(first.swapKb == 32L, "process swap usage parsed");
        check(first.threadCount == 7L, "thread count parsed");
        check(first.openFdCount == 3L, "FD count includes numeric descriptors");
        check(first.socketFdCount == 1L, "socket FD count parsed");

        f.files.put("/proc/self/stat", stat(180, 70));
        KingProcessTelemetry.Snapshot second = telemetry.sample(f, 2000L, 100L);
        check(Math.abs(second.cpuPercent - 100.0) < 0.0001, "CPU delta is measured over monotonic interval");
        check(second.cpuIntervalMs == 1000L, "CPU sample exposes its monotonic measurement interval");

        KingProcessTelemetry.Snapshot regressed = telemetry.sample(f, 1500L, 100L);
        check(regressed.cpuPercent == KingProcStats.INVALID, "clock regression invalidates current sample");
        check(regressed.cpuIntervalMs == KingProcStats.INVALID, "clock regression invalidates interval evidence");
        check(telemetry.latest() == second, "stale sample cannot replace newest published snapshot");
        KingProcessTelemetry.Snapshot zeroTime = telemetry.sample(f, 0L, 100L);
        check(zeroTime.cpuPercent == KingProcStats.INVALID && telemetry.latest() == second,
                "zero timestamp cannot roll back a valid published snapshot");
        f.files.put("/proc/self/stat", stat(260, 90));
        KingProcessTelemetry.Snapshot recovered = telemetry.sample(f, 3000L, 100L);
        check(Math.abs(recovered.cpuPercent - 100.0) < 0.0001,
                "clock regression must not rewind the last good CPU baseline");
        check(recovered.cpuIntervalMs == 1000L, "recovered CPU interval spans the latest valid baseline");

        f.files.remove("/proc/self/stat"); // transient procfs read failure must not erase the last good baseline
        KingProcessTelemetry.Snapshot missingTicks = telemetry.sample(f, 4000L, 100L);
        check(missingTicks.cpuPercent == KingProcStats.INVALID, "missing CPU counter stays invalid");
        check(missingTicks.cpuIntervalMs == KingProcStats.INVALID, "missing CPU counter has no valid interval");
        f.files.put("/proc/self/stat", stat(420, 100));
        KingProcessTelemetry.Snapshot afterMissing = telemetry.sample(f, 5000L, 100L);
        check(Math.abs(afterMissing.cpuPercent - 85.0) < 0.0001,
                "CPU sampling resumes across a missing read using the last valid baseline");
        check(afterMissing.cpuIntervalMs == 2000L, "recovered sample reports the full retained-baseline interval");

        f.descriptors = new String[] {"0", "1", "2"};
        f.links.remove("/proc/self/fd/2"); // descriptor vanished between list and readlink
        KingProcessTelemetry.Snapshot raced = telemetry.sample(f, 6000L, 100L);
        check(raced.openFdCount == 2L, "vanished descriptor is skipped");
        check(raced.socketFdCount == 1L, "socket count survives descriptor race");

        f.descriptors = new String[] {"0", "not-a-fd"};
        KingProcessTelemetry.Snapshot malformed = telemetry.sample(f, 7000L, 100L);
        check(malformed.openFdCount == KingProcStats.INVALID, "malformed FD listing is invalid");
        check(malformed.socketFdCount == KingProcStats.INVALID, "malformed FD listing invalidates socket count");

        f.descriptors = null;
        KingProcessTelemetry.Snapshot unavailable = telemetry.sample(f, 8000L, 100L);
        check(unavailable.openFdCount == KingProcStats.INVALID, "unavailable FD listing is invalid");
        check(telemetry.latest() == unavailable, "latest snapshot is published atomically");

        check(KingProcStats.vmSizeKb("VmSize: 1 kB\n") == 1L, "single-kilobyte virtual size accepted");
        check(KingProcStats.vmSwapKb("VmSwap: malformed kB\n") == KingProcStats.INVALID,
                "malformed swap telemetry remains invalid");
        check(KingProcStats.vmPeakRssKb("VmHWM: 999\n") == KingProcStats.INVALID,
                "missing memory unit remains invalid");
        System.out.println("KingProcessTelemetryCheck: " + assertions + " assertions passed");
    }
}
