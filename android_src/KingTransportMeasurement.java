package com.kingvpn.king_vpn;

/**
 * One validated run of transport measurements for a single (config, core) pair.
 * A run with failure NONE is a successful run. Any other value names the stage that failed, so a
 * failure is never confused with a run that was simply not measured.
 */
public final class KingTransportMeasurement {

    public enum Failure { NONE, DNS, CONNECT, TLS, TIMEOUT, TRANSPORT }

    public final String configKey;
    public final String coreId;
    public final String runId;
    public final long observedAtMs;
    public final Failure failure;
    /** Median connect time in milliseconds; NaN when no connect succeeded. */
    public final double latencyMs;
    public final long transferBytes;
    public final long transferNanos;
    public final int probesSent;
    public final int probesLost;
    public final boolean ipv4Resolved;
    public final boolean ipv6Resolved;
    public final boolean dnsOk;
    /** True only when the run went through the live core. A plain socket probe never sets this. */
    public final boolean runtimeObserved;
    /** Null means the leak check was not run. */
    public final Boolean dnsLeakPassed;
    public final Boolean ipLeakPassed;

    public KingTransportMeasurement(String configKey, String coreId, String runId, long observedAtMs,
                                    Failure failure, double latencyMs, long transferBytes, long transferNanos,
                                    int probesSent, int probesLost, boolean ipv4Resolved, boolean ipv6Resolved,
                                    boolean dnsOk, boolean runtimeObserved, Boolean dnsLeakPassed,
                                    Boolean ipLeakPassed) {
        if (configKey == null || configKey.trim().isEmpty()) {
            throw new IllegalArgumentException("configKey is required");
        }
        if (coreId == null || coreId.trim().isEmpty()) {
            throw new IllegalArgumentException("coreId is required");
        }
        if (runId == null || runId.trim().isEmpty()) {
            throw new IllegalArgumentException("runId is required");
        }
        if (observedAtMs <= 0L) {
            throw new IllegalArgumentException("observedAtMs must be positive");
        }
        if (failure == null) {
            throw new IllegalArgumentException("failure is required");
        }
        if (!Double.isNaN(latencyMs) && (Double.isInfinite(latencyMs) || latencyMs < 0.0)) {
            throw new IllegalArgumentException("latencyMs out of range");
        }
        if (transferBytes < 0L || transferNanos < 0L) {
            throw new IllegalArgumentException("transfer values must be non-negative");
        }
        if (transferBytes > 0L && transferNanos == 0L) {
            throw new IllegalArgumentException("bytes without elapsed time");
        }
        if (probesSent < 0 || probesLost < 0 || probesLost > probesSent) {
            throw new IllegalArgumentException("probe counts out of range");
        }
        this.configKey = configKey;
        this.coreId = KingCoreIds.normalize(coreId);
        this.runId = runId;
        this.observedAtMs = observedAtMs;
        this.failure = failure;
        this.latencyMs = latencyMs;
        this.transferBytes = transferBytes;
        this.transferNanos = transferNanos;
        this.probesSent = probesSent;
        this.probesLost = probesLost;
        this.ipv4Resolved = ipv4Resolved;
        this.ipv6Resolved = ipv6Resolved;
        this.dnsOk = dnsOk;
        this.runtimeObserved = runtimeObserved;
        this.dnsLeakPassed = dnsLeakPassed;
        this.ipLeakPassed = ipLeakPassed;
    }
}
