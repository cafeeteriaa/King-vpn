package com.kingvpn.king_vpn;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;

/** Probe checks against loopback endpoints only. No internet and no DNS are used. */
public final class KingTransportProbeCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static void expectIae(Runnable r, String name) {
        checks++;
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        System.out.println("check failed (no IAE): " + name);
        System.exit(1);
    }

    /** Accepts connections on loopback. Every connection receives the payload, then the socket closes. */
    static final class PayloadServer implements AutoCloseable {
        private final ServerSocket ss;
        private final int payload;
        private volatile boolean running = true;
        private final Thread thread;

        PayloadServer(int payloadBytes) throws IOException {
            this.ss = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            this.payload = payloadBytes;
            this.thread = new Thread(this::loop, "payload-server");
            this.thread.setDaemon(true);
            this.thread.start();
        }

        private void loop() {
            while (running) {
                try (Socket c = ss.accept()) {
                    OutputStream o = c.getOutputStream();
                    byte[] b = new byte[16384];
                    int left = payload;
                    while (left > 0) {
                        int n = Math.min(b.length, left);
                        o.write(b, 0, n);
                        left -= n;
                    }
                } catch (IOException e) {
                    if (!running) return;
                }
            }
        }

        int port() {
            return ss.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            running = false;
            ss.close();
        }
    }

    private static final KingTransportProbe.Resolver LOOPBACK = new KingTransportProbe.Resolver() {
        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            return new InetAddress[] { InetAddress.getByName("127.0.0.1") };
        }
    };

    private static KingTransportProbe.Resolver fallbackResolver(final InetAddress first, final InetAddress second) {
        return new KingTransportProbe.Resolver() {
            @Override public InetAddress[] resolve(String host) {
                return new InetAddress[] { first, second };
            }
        };
    }

    private static final KingTransportProbe.Resolver NO_DNS = new KingTransportProbe.Resolver() {
        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            throw new UnknownHostException("simulated");
        }
    };

    public static void main(String[] args) throws IOException {
        long now = 5_000_000L;
        long payload = 512L * 1024L;

        // Options validation.
        expectIae(() -> new KingTransportProbe.Options(0, 1000, 1000, 0, LOOPBACK), "zero latency samples");
        expectIae(() -> new KingTransportProbe.Options(3, 50, 1000, 0, LOOPBACK), "connect timeout too small");
        expectIae(() -> new KingTransportProbe.Options(3, 1000, 50, 0, LOOPBACK), "read timeout too small");
        expectIae(() -> new KingTransportProbe.Options(3, 1000, 1000, 65L * 1024L * 1024L, LOOPBACK), "transfer too large");
        expectIae(() -> new KingTransportProbe.Options(3, 1000, 1000, 0, null), "resolver required");

        // Successful run: latency samples and a timed transfer.
        try (PayloadServer s = new PayloadServer((int) payload)) {
            KingTransportProbe.Options o = new KingTransportProbe.Options(3, 2000, 3000, payload, LOOPBACK);
            KingTransportMeasurement m = KingTransportProbe.run("cfg", "xray", "example.test", s.port(), o, now, "run-ok");
            check(m.failure == KingTransportMeasurement.Failure.NONE, "loopback run succeeds: " + m.failure);
            check(!Double.isNaN(m.latencyMs) && m.latencyMs >= 0.0, "latency measured");
            check(m.probesSent == 3 && m.probesLost == 0, "all latency probes answered");
            check(m.transferBytes == payload, "full payload received");
            check(m.transferNanos > 0L, "transfer time measured");
            check(m.ipv4Resolved && !m.ipv6Resolved && m.dnsOk, "address family and DNS recorded");
            check(!m.runtimeObserved, "a socket probe never claims runtime observation");
            check(m.dnsLeakPassed == null && m.ipLeakPassed == null, "leak checks are not claimed by a socket probe");
            check(m.observedAtMs == now && m.runId.equals("run-ok") && m.coreId.equals("xray"), "identity preserved");
            double mbps = payload * 8.0 / (m.transferNanos / 1e9) / 1e6;
            check(mbps > 0.0 && !Double.isInfinite(mbps), "loopback throughput is positive and finite");
        }

        // DNS can return several A/AAAA addresses. A dead first address must not
        // hide a reachable later address; the successful address is reused for transfer.
        try (PayloadServer s = new PayloadServer(2048)) {
            InetAddress deadFirst = InetAddress.getByAddress(new byte[] {127, 0, 0, 2});
            InetAddress liveSecond = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
            KingTransportProbe.Resolver fallback = fallbackResolver(deadFirst, liveSecond);
            KingTransportMeasurement recovered = KingTransportProbe.run("cfg", "xray", "multi.example",
                    s.port(), new KingTransportProbe.Options(3, 500, 1000, 2048, fallback), now, "run-fallback");
            check(recovered.failure == KingTransportMeasurement.Failure.NONE,
                    "reachable later DNS address is used: " + recovered.failure);
            check(recovered.probesSent == 3 && recovered.probesLost == 0,
                    "address fallback does not count a logical probe as lost");
            check(recovered.transferBytes == 2048L,
                    "transfer uses the address that passed the connect probe");
            check(recovered.ipv4Resolved && !recovered.ipv6Resolved,
                    "family inventory includes all resolved candidates");
        }

        // DNS failure is classified as DNS, not as a connect failure.
        KingTransportMeasurement dns = KingTransportProbe.run("cfg", "xray", "nowhere.test", 1,
                new KingTransportProbe.Options(3, 2000, 3000, 0, NO_DNS), now, "run-dns");
        check(dns.failure == KingTransportMeasurement.Failure.DNS && !dns.dnsOk, "resolution failure classified as DNS");
        check(Double.isNaN(dns.latencyMs) && dns.transferBytes == 0L, "DNS failure carries no measurements");

        // Refused connection: a port with nothing listening.
        int closedPort;
        try (ServerSocket tmp = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closedPort = tmp.getLocalPort();
        }
        KingTransportMeasurement refused = KingTransportProbe.run("cfg", "xray", "example.test", closedPort,
                new KingTransportProbe.Options(3, 2000, 3000, 0, LOOPBACK), now, "run-refused");
        check(refused.failure == KingTransportMeasurement.Failure.CONNECT, "refused connection classified as CONNECT: " + refused.failure);
        check(refused.probesLost == refused.probesSent && refused.probesSent == 3, "every refused probe is counted as lost");
        check(Double.isNaN(refused.latencyMs), "no latency when nothing connected");

        // Truncated transfer: the endpoint sends less than requested and closes.
        try (PayloadServer s = new PayloadServer(1000)) {
            KingTransportMeasurement partial = KingTransportProbe.run("cfg", "xray", "example.test", s.port(),
                    new KingTransportProbe.Options(3, 2000, 3000, payload, LOOPBACK), now, "run-partial");
            check(partial.failure == KingTransportMeasurement.Failure.TRANSPORT, "truncated transfer classified as TRANSPORT: " + partial.failure);
            check(partial.transferBytes == 1000L, "partial bytes recorded exactly");
            check(KingTransportAnalyzers.throughputMbps(java.util.Collections.singletonList(partial)) == null,
                    "truncated run gives no throughput through the real analyzer");
        }

        System.out.println("KingTransportProbeCheck OK: " + checks + " checks");
    }

}
