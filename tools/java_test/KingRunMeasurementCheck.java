package com.kingvpn.king_vpn;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Session 31: the run-bound measurement API against a real loopback server.
 * Covers: a current run is usable; a superseded run never touches the network; cancellation and a stalled body
 * are not usable and end within their budget; a route without the live core is never usable.
 */
public final class KingRunMeasurementCheck {
    private static int checks = 0;
    private static final String CFG = "cfg-measure";
    private static final String CORE = "xray";

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    /** Serves either a complete body, or headers followed by a stall. Counts every accepted connection. */
    static final class Server implements Runnable {
        final ServerSocket ss;
        final boolean stall;
        final AtomicInteger connections = new AtomicInteger();
        private volatile boolean closed = false;

        Server(boolean stall) throws IOException {
            this.ss = new ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"));
            this.stall = stall;
            Thread t = new Thread(this, "king-check-server");
            t.setDaemon(true);
            t.start();
        }

        int port() { return ss.getLocalPort(); }

        URL url() throws IOException {
            return new URL("http://127.0.0.1:" + port() + "/probe");
        }

        public void run() {
            while (!closed) {
                try {
                    Socket s = ss.accept();
                    connections.incrementAndGet();
                    new Thread(() -> serve(s), "king-check-conn").start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void serve(Socket s) {
            try (Socket sock = s) {
                InputStream in = sock.getInputStream();
                int prev = 0, cur, seen = 0;
                while ((cur = in.read()) != -1) {
                    if (prev == '\r' && cur == '\n' && ++seen == 2) break;
                    if (cur != '\r' && cur != '\n') seen = 0;
                    prev = cur;
                }
                OutputStream out = sock.getOutputStream();
                if (stall) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 200000\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    out.write(new byte[1024]);
                    out.flush();
                    Thread.sleep(5_000L);
                } else {
                    byte[] body = new byte[65_536];
                    out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                    out.write(body);
                    out.flush();
                }
            } catch (IOException | InterruptedException ignored) {
                // The client may have given up: that is the scenario under test.
            }
        }

        void stop() throws IOException {
            closed = true;
            ss.close();
        }
    }

    public static void main(String[] args) throws Exception {
        KingLiveMeasurement.Route up = new KingLiveMeasurement.Route(null, true);
        KingLiveMeasurement.Route down = new KingLiveMeasurement.Route(null, false);

        // A. Current run, healthy server: usable and recorded.
        Server good = new Server(false);
        KingRunLedger ledger = new KingRunLedger();
        KingRunLedger.Token t = ledger.begin(KingRunIds.resourceIdFor(CFG), CFG, CORE, 10_000L, System.currentTimeMillis());
        KingRunMeasurement.Outcome ok = KingRunMeasurement.measure(ledger, t, good.url(), up, 3_000, 3_000,
                1_048_576L, null, null, System.currentTimeMillis());
        check(ok.usable(), "a current run with throughput through the live core is usable (verdict=" + ok.verdict + ", status=" + ok.status + ")");
        check(ok.accept == KingRunLedger.Accept.RECORDED, "the usable result is recorded for the run");
        check(ledger.stateOf(t) == KingRunLedger.State.COMPLETED, "the run is COMPLETED after its result");
        check(ledger.complete(t, "again", System.currentTimeMillis()) == KingRunLedger.Accept.REFUSED_ALREADY_COMPLETED,
                "a second result for the completed run is refused");
        good.stop();

        // B. Superseded run: never touches the network.
        Server probe = new Server(false);
        KingRunLedger.Token old = ledger.begin(KingRunIds.resourceIdFor("cfg-b"), "cfg-b", CORE, 10_000L, System.currentTimeMillis());
        KingRunLedger.Token fresh = ledger.begin(KingRunIds.resourceIdFor("cfg-b"), "cfg-b", CORE, 10_000L, System.currentTimeMillis());
        KingRunMeasurement.Outcome late = KingRunMeasurement.measure(ledger, old, probe.url(), up, 3_000, 3_000,
                1_048_576L, null, null, System.currentTimeMillis());
        check(late.accept == KingRunLedger.Accept.REFUSED_SUPERSEDED && late.status == null,
                "a superseded run is refused before any transfer");
        Thread.sleep(150L);
        check(probe.connections.get() == 0, "a superseded run opens no connection (connections=" + probe.connections.get() + ")");
        check(!late.usable(), "a superseded run is never usable");
        check(ledger.isCurrent(fresh, System.currentTimeMillis()), "the newer run is still current");
        probe.stop();

        // C. Cancelled during the transfer: not usable.
        Server slow = new Server(true);
        KingRunLedger.Token ct = ledger.begin(KingRunIds.resourceIdFor("cfg-c"), "cfg-c", CORE, 10_000L, System.currentTimeMillis());
        final long startC = System.nanoTime();
        KingRunMeasurement.Outcome cancelled = KingRunMeasurement.measure(ledger, ct, slow.url(), up, 3_000, 3_000,
                1_048_576L, () -> System.nanoTime() - startC > 300_000_000L, null, System.currentTimeMillis());
        check(!cancelled.usable(), "a cancelled measurement is never usable");
        check(cancelled.status == KingLiveMeasurement.Status.CANCELLED || cancelled.status == KingLiveMeasurement.Status.TIMEOUT,
                "a cancelled stalled transfer ends as CANCELLED or TIMEOUT (status=" + cancelled.status + ")");
        check((System.nanoTime() - startC) / 1_000_000L < 3_000L, "cancellation ends the transfer well before the read timeout");
        check(ledger.stateOf(ct) == KingRunLedger.State.CANCELLED,
                "a cancelled measurement leaves the run CANCELLED, not COMPLETED");
        slow.stop();

        // D. Stalled body with a short budget: the run deadline ends it, and it is not usable.
        Server stall = new Server(true);
        KingRunLedger.Token dt = ledger.begin(KingRunIds.resourceIdFor("cfg-d"), "cfg-d", CORE, 400L, System.currentTimeMillis());
        long startD = System.nanoTime();
        KingRunMeasurement.Outcome deadline = KingRunMeasurement.measure(ledger, dt, stall.url(), up, 3_000, 3_000,
                1_048_576L, null, null, System.currentTimeMillis());
        long tookD = (System.nanoTime() - startD) / 1_000_000L;
        check(!deadline.usable(), "a stalled run past its budget is never usable");
        check(tookD < 2_500L, "a stalled run ends near its budget, not at the read timeout (took " + tookD + " ms)");
        check(deadline.accept == KingRunLedger.Accept.REFUSED_EXPIRED,
                "the ledger uses the measurement end time and refuses a result after the run budget");
        check(ledger.stateOf(dt) == KingRunLedger.State.EXPIRED,
                "a timed-out measurement leaves the run EXPIRED rather than COMPLETED");
        stall.stop();

        // E. Route without the live core: no transfer is attempted and nothing is usable.
        Server none = new Server(false);
        KingRunLedger.Token et = ledger.begin(KingRunIds.resourceIdFor("cfg-e"), "cfg-e", CORE, 10_000L, System.currentTimeMillis());
        KingRunMeasurement.Outcome noCore = KingRunMeasurement.measure(ledger, et, none.url(), down, 3_000, 3_000,
                1_048_576L, null, null, System.currentTimeMillis());
        check(!noCore.usable(), "a route without the live core is never usable");
        check(noCore.status == KingLiveMeasurement.Status.CORE_NOT_RUNNING, "the status says the core is not running");
        none.stop();

        System.out.println("OK KingRunMeasurementCheck " + checks + " checks");
    }
}
