package com.kingvpn.king_vpn;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;

/**
 * Deadline behaviour of KingLiveMeasurement.run against real local sockets. A server that stalls must not hold the
 * run past its deadline even when the configured connect and read timeouts are far longer than the deadline.
 * Pure Java, loopback only; no Android code and no network access beyond 127.0.0.1.
 */
public final class KingDeadlineBoundCheck {
    private static int checks = 0;
    private static final int LONG_TIMEOUT_MS = 10_000;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    /** Stall modes: the server accepts, reads the request, then either never answers, or sends headers and no body. */
    private static final int STALL_BEFORE_HEADERS = 0;
    private static final int STALL_BODY = 1;
    private static final int HEALTHY = 2;
    /** Sends one body byte at once, one more after 1.4 s, then stalls: a late read must not outlive the deadline. */
    private static final int TRICKLE = 3;
    /** Chunked transfer: three chunks of 1000 bytes. Only the 3000 payload bytes may be counted. */
    private static final int CHUNKED = 4;

    private static ServerSocket serve(int mode) throws Exception {
        ServerSocket ss = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(() -> {
            try (Socket s = ss.accept()) {
                InputStream in = s.getInputStream();
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                int prev = -1, cur;
                int crlf = 0;
                while ((cur = in.read()) != -1) {
                    req.write(cur);
                    if (prev == '\r' && cur == '\n') crlf++; else if (cur != '\r' && cur != '\n') crlf = 0;
                    if (crlf >= 2) break;
                    prev = cur;
                }
                OutputStream out = s.getOutputStream();
                if (mode == STALL_BEFORE_HEADERS) {
                    Thread.sleep(30_000);
                } else if (mode == STALL_BODY) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    out.flush();
                    Thread.sleep(30_000);
                } else if (mode == CHUNKED) {
                    out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    for (int k = 0; k < 3; k++) {
                        out.write("3E8\r\n".getBytes("US-ASCII"));
                        out.write(new byte[1000]);
                        out.write("\r\n".getBytes("US-ASCII"));
                    }
                    out.write("0\r\n\r\n".getBytes("US-ASCII"));
                    out.flush();
                } else if (mode == TRICKLE) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    out.write('x');
                    out.flush();
                    Thread.sleep(1_400L);
                    out.write('y');
                    out.flush();
                    Thread.sleep(30_000);
                } else {
                    byte[] body = new byte[65_536];
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    out.write(body);
                    out.flush();
                }
            } catch (Exception ignored) {
                // The client closed the socket; nothing to do.
            }
        });
        t.setDaemon(true);
        t.start();
        return ss;
    }

    private static KingLiveMeasurement.Result run(ServerSocket ss, int connect, int read, long deadline) throws Exception {
        URL url = new URL("http://127.0.0.1:" + ss.getLocalPort() + "/probe");
        KingLiveMeasurement.Route route = new KingLiveMeasurement.Route(null, true);
        return KingLiveMeasurement.run("res-d", "res-d/run-1", "cfg-d", "xray", url, route,
                20_000_000L, connect, read, 1_048_576L, deadline, null, null);
    }

    public static void main(String[] args) throws Exception {
        // 1. Server never answers. Timeouts are 10 s but the run has 600 ms: it must end near 600 ms, not 10 s.
        ServerSocket a = serve(STALL_BEFORE_HEADERS);
        long t0 = System.nanoTime();
        KingLiveMeasurement.Result r1 = run(a, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 600L);
        long ms1 = (System.nanoTime() - t0) / 1_000_000L;
        a.close();
        check(r1.status == KingLiveMeasurement.Status.TIMEOUT, "silent server ends as TIMEOUT");
        check(ms1 < 4_000L, "silent server does not hold the run past its deadline (took " + ms1 + " ms)");

        // 2. Headers arrive, body stalls. The read timeout must be clamped to the remaining deadline.
        ServerSocket b = serve(STALL_BODY);
        t0 = System.nanoTime();
        KingLiveMeasurement.Result r2 = run(b, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 800L);
        long ms2 = (System.nanoTime() - t0) / 1_000_000L;
        b.close();
        check(r2.status == KingLiveMeasurement.Status.TIMEOUT, "stalled body ends as TIMEOUT");
        check(ms2 < 4_000L, "stalled body does not hold the run past its deadline (took " + ms2 + " ms)");

        // 3. A deadline of zero or less is refused by validation, not turned into an open socket.
        ServerSocket c = serve(HEALTHY);
        KingLiveMeasurement.Result r3 = run(c, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 0L);
        c.close();
        check(r3.status == KingLiveMeasurement.Status.INVALID, "zero deadline is rejected as invalid");

        // 4. A very large deadline must not overflow into a negative bound (the old nanosecond multiplication did).
        ServerSocket d = serve(HEALTHY);
        KingLiveMeasurement.Result r4 = run(d, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, Long.MAX_VALUE / 4L);
        d.close();
        check(r4.status == KingLiveMeasurement.Status.OK, "huge deadline completes a healthy transfer (status "
                + r4.status + ")");
        check(r4.transferBytes == 65_536L, "healthy transfer reports every byte");

        // 5. A healthy transfer under a normal deadline still succeeds.
        ServerSocket e = serve(HEALTHY);
        KingLiveMeasurement.Result r5 = run(e, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 5_000L);
        e.close();
        check(r5.status == KingLiveMeasurement.Status.OK, "healthy transfer completes under a normal deadline");

        // 6. A late read: the second byte arrives at 1.4 s, the run deadline is 1.5 s, and the body then stalls.
        //    The raw-socket path closes the socket at the deadline, so the stall ends near 1.5 s, not 2.9 s.
        ServerSocket f = serve(TRICKLE);
        t0 = System.nanoTime();
        KingLiveMeasurement.Result r6 = run(f, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 1_500L);
        long ms6 = (System.nanoTime() - t0) / 1_000_000L;
        f.close();
        check(r6.status == KingLiveMeasurement.Status.TIMEOUT, "late stalled read ends as TIMEOUT");
        check(ms6 < 2_500L, "late stalled read is bounded by the deadline (took " + ms6 + " ms)");

        // 7. Cancellation during a blocked read: the cancel flag is raised 300 ms in, while the body is stalled.
        //    The run must end as CANCELLED near that moment, not at the 10 s read timeout or the 30 s deadline.
        ServerSocket g = serve(STALL_BODY);
        final java.util.concurrent.atomic.AtomicBoolean flag = new java.util.concurrent.atomic.AtomicBoolean(false);
        Thread canceller = new Thread(() -> {
            try {
                Thread.sleep(300L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            flag.set(true);
        });
        canceller.setDaemon(true);
        canceller.start();
        URL urlG = new URL("http://127.0.0.1:" + g.getLocalPort() + "/probe");
        t0 = System.nanoTime();
        KingLiveMeasurement.Result r7 = KingLiveMeasurement.run("res-d", "res-d/run-7", "cfg-d", "xray", urlG,
                new KingLiveMeasurement.Route(null, true), 20_000_000L, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS,
                1_048_576L, 30_000L, () -> flag.get(), null);
        long ms7 = (System.nanoTime() - t0) / 1_000_000L;
        g.close();
        check(r7.status == KingLiveMeasurement.Status.CANCELLED, "cancelled blocked read ends as CANCELLED (" + r7.status + ")");
        check(r7.measurement == null, "a cancelled run publishes no measurement");
        check(ms7 < 2_000L, "cancellation interrupts the blocked read promptly (took " + ms7 + " ms)");

        // 8. Chunked framing is not payload: only the 3000 data bytes are counted, never the size lines or the CRLFs.
        ServerSocket h = serve(CHUNKED);
        KingLiveMeasurement.Result r8 = run(h, LONG_TIMEOUT_MS, LONG_TIMEOUT_MS, 5_000L);
        h.close();
        check(r8.status == KingLiveMeasurement.Status.OK, "chunked transfer completes (" + r8.status + ")");
        check(r8.transferBytes == 3_000L, "chunked transfer counts payload bytes only (" + r8.transferBytes + ")");

        System.out.println("OK KingDeadlineBoundCheck " + checks + " checks");
        System.exit(0);
    }
}
