package com.kingvpn.king_vpn;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/**
 * Direct TCP measurement of an endpoint: DNS resolution, repeated connect latency, and an optional timed
 * download from an endpoint that sends a payload. It runs no VPN core and no TUN, so the run it returns
 * never sets runtimeObserved. Throughput is measured only against endpoints that send a payload.
 * Upload is not measured by this probe.
 */
public final class KingTransportProbe {

    /** Resolves a host name. Injected so tests never depend on the network. */
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public static final Resolver SYSTEM = new Resolver() {
        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            return InetAddress.getAllByName(host);
        }
    };

    public static final class Options {
        public final int latencySamples;
        public final int connectTimeoutMs;
        public final int readTimeoutMs;
        public final long transferBytes;
        public final Resolver resolver;

        public Options(int latencySamples, int connectTimeoutMs, int readTimeoutMs, long transferBytes, Resolver resolver) {
            if (latencySamples < 1 || latencySamples > 20) throw new IllegalArgumentException("latencySamples 1..20");
            if (connectTimeoutMs < 100 || connectTimeoutMs > 60000) throw new IllegalArgumentException("connectTimeoutMs");
            if (readTimeoutMs < 100 || readTimeoutMs > 60000) throw new IllegalArgumentException("readTimeoutMs");
            if (transferBytes < 0L || transferBytes > 64L * 1024L * 1024L) throw new IllegalArgumentException("transferBytes");
            if (resolver == null) throw new IllegalArgumentException("resolver is required");
            this.latencySamples = latencySamples;
            this.connectTimeoutMs = connectTimeoutMs;
            this.readTimeoutMs = readTimeoutMs;
            this.transferBytes = transferBytes;
            this.resolver = resolver;
        }
    }

    private KingTransportProbe() {}

    public static KingTransportMeasurement run(String configKey, String coreId, String host, int port,
                                               Options o, long nowMs, String runId) {
        KingTransportMeasurement.Failure fail;
        InetAddress[] addrs;
        try {
            addrs = o.resolver.resolve(host);
        } catch (UnknownHostException e) {
            return failed(configKey, coreId, runId, nowMs, KingTransportMeasurement.Failure.DNS, false, false, false, o.latencySamples);
        }
        if (addrs == null || addrs.length == 0) {
            return failed(configKey, coreId, runId, nowMs, KingTransportMeasurement.Failure.DNS, false, false, false, o.latencySamples);
        }
        boolean v4 = false;
        boolean v6 = false;
        InetAddress target = addrs[0];
        for (InetAddress a : addrs) {
            if (a instanceof Inet4Address) v4 = true;
            if (a instanceof Inet6Address) v6 = true;
        }

        List<Double> latencies = new ArrayList<>();
        int lost = 0;
        fail = KingTransportMeasurement.Failure.NONE;
        InetAddress selectedAddress = null;
        for (int i = 0; i < o.latencySamples; i++) {
            boolean connected = false;
            KingTransportMeasurement.Failure sampleFailure = KingTransportMeasurement.Failure.CONNECT;
            // Bound the complete address fallback to one connect-timeout budget;
            // trying extra DNS answers must not multiply the caller's latency budget.
            long deadlineNanos = System.nanoTime() + (long) o.connectTimeoutMs * 1_000_000L;
            int candidatesRemaining = 0;
            for (InetAddress address : addrs) {
                if (address != null) candidatesRemaining++;
            }
            for (InetAddress candidate : addrs) {
                if (candidate == null) continue;
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    sampleFailure = KingTransportMeasurement.Failure.TIMEOUT;
                    break;
                }
                long candidateBudgetNanos = Math.max(1L, remainingNanos / candidatesRemaining);
                candidatesRemaining--;
                int remainingMs = (int) Math.max(1L,
                        Math.min(Integer.MAX_VALUE, (candidateBudgetNanos + 999_999L) / 1_000_000L));
                long t0 = System.nanoTime();
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(candidate, port), remainingMs);
                    latencies.add((System.nanoTime() - t0) / 1e6);
                    selectedAddress = candidate;
                    connected = true;
                    break;
                } catch (SocketTimeoutException e) {
                    sampleFailure = KingTransportMeasurement.Failure.TIMEOUT;
                } catch (IOException e) {
                    // Try the next address returned for this same hostname before
                    // classifying the logical probe as lost.
                }
            }
            if (!connected) {
                lost++;
                if (sampleFailure == KingTransportMeasurement.Failure.TIMEOUT ||
                        fail == KingTransportMeasurement.Failure.NONE) {
                    fail = sampleFailure;
                }
            }
        }
        if (latencies.isEmpty()) {
            return failed(configKey, coreId, runId, nowMs, fail, v4, v6, true, o.latencySamples, lost);
        }

        double latencyMs = KingTransportAnalyzers.median(latencies);
        long bytes = 0L;
        long nanos = 0L;
        if (o.transferBytes > 0L) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(selectedAddress != null ? selectedAddress : target, port), o.connectTimeoutMs);
                s.setSoTimeout(o.readTimeoutMs);
                InputStream in = s.getInputStream();
                byte[] buf = new byte[16384];
                long t1 = System.nanoTime();
                while (bytes < o.transferBytes) {
                    int want = (int) Math.min(buf.length, o.transferBytes - bytes);
                    int r = in.read(buf, 0, want);
                    if (r < 0) break;
                    bytes += r;
                }
                nanos = Math.max(1L, System.nanoTime() - t1);
                if (bytes < o.transferBytes) {
                    fail = KingTransportMeasurement.Failure.TRANSPORT;
                }
            } catch (SocketTimeoutException e) {
                fail = KingTransportMeasurement.Failure.TIMEOUT;
            } catch (IOException e) {
                fail = KingTransportMeasurement.Failure.TRANSPORT;
            }
        }

        return new KingTransportMeasurement(configKey, coreId, runId, nowMs, fail, latencyMs,
                bytes, nanos, o.latencySamples, lost, v4, v6, true, false, null, null);
    }

    private static KingTransportMeasurement failed(String configKey, String coreId, String runId, long nowMs,
                                                   KingTransportMeasurement.Failure f, boolean v4, boolean v6,
                                                   boolean dnsOk, int sent) {
        return failed(configKey, coreId, runId, nowMs, f, v4, v6, dnsOk, sent, sent);
    }

    private static KingTransportMeasurement failed(String configKey, String coreId, String runId, long nowMs,
                                                   KingTransportMeasurement.Failure f, boolean v4, boolean v6,
                                                   boolean dnsOk, int sent, int lost) {
        return new KingTransportMeasurement(configKey, coreId, runId, nowMs, f, Double.NaN,
                0L, 0L, sent, lost, v4, v6, dnsOk, false, null, null);
    }
}
