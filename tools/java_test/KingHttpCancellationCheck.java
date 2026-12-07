package com.kingvpn.king_vpn;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.util.concurrent.atomic.AtomicInteger;

/** Exercises cancellation and total-deadline interruption on the HttpURLConnection proxy path. */
public final class KingHttpCancellationCheck {
    private static int checks;

    private static void check(boolean ok, String label) {
        checks++;
        if (!ok) throw new AssertionError(label);
    }

    private static final class StallProxy implements AutoCloseable {
        final ServerSocket server;
        final AtomicInteger accepted = new AtomicInteger();
        final boolean stall;
        volatile boolean closed;

        StallProxy(boolean stall) throws Exception {
            this.stall = stall;
            server = new ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"));
            Thread acceptor = new Thread(() -> {
                while (!closed) {
                    try {
                        Socket socket = server.accept();
                        accepted.incrementAndGet();
                        Thread worker = new Thread(() -> serve(socket), "king-http-cancel-proxy-client");
                        worker.setDaemon(true);
                        worker.start();
                    } catch (Exception e) {
                        return;
                    }
                }
            }, "king-http-cancel-proxy-accept");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        private void serve(Socket socket) {
            try (Socket s = socket) {
                InputStream in = s.getInputStream();
                int state = 0;
                while (state < 4) {
                    int b = in.read();
                    if (b < 0) return;
                    if ((state == 0 || state == 2) && b == '\r') state++;
                    else if ((state == 1 || state == 3) && b == '\n') state++;
                    else state = b == '\r' ? 1 : 0;
                }
                OutputStream out = s.getOutputStream();
                if (stall) {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 200000\r\nConnection: close\r\n\r\n".getBytes("US-ASCII"));
                    out.write(new byte[1024]);
                    out.flush();
                    Thread.sleep(5_000L);
                } else {
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".getBytes("US-ASCII"));
                    out.flush();
                }
            } catch (Exception ignored) {
                // Client disconnect is the expected cancellation/deadline signal.
            }
        }

        Proxy proxy() { return new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", server.getLocalPort())); }
        public void close() throws Exception { closed = true; server.close(); }
    }

    public static void main(String[] args) throws Exception {
        final String config = "proxy-cancel-check";
        final String resource = KingRunIds.resourceIdFor(config);
        final String run = resource + "/proxy-cancel";
        final URL url = new URL("http://measurement.invalid/payload");
        final KingLiveMeasurement.Route route;

        try (StallProxy proxy = new StallProxy(true)) {
            route = new KingLiveMeasurement.Route(proxy.proxy(), true);
            long start = System.nanoTime();
            KingLiveMeasurement.Result cancelled = KingLiveMeasurement.run(resource, run, config, "xray", url, route,
                    System.currentTimeMillis(), 3_000, 3_000, 1_000_000L, 4_000L,
                    () -> System.nanoTime() - start >= 250_000_000L, null);
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            check(cancelled.status == KingLiveMeasurement.Status.CANCELLED,
                    "proxy cancellation is classified CANCELLED, got " + cancelled.status);
            check(elapsed < 1_500L, "proxy cancellation interrupts a blocked body read, elapsed=" + elapsed);
            check(proxy.accepted.get() == 1, "one proxy request was observed");
        }

        try (StallProxy proxy = new StallProxy(true)) {
            KingLiveMeasurement.Route deadlineRoute = new KingLiveMeasurement.Route(proxy.proxy(), true);
            long start = System.nanoTime();
            KingLiveMeasurement.Result timedOut = KingLiveMeasurement.run(resource, resource + "/proxy-deadline",
                    config, "xray", url, deadlineRoute, System.currentTimeMillis(), 3_000, 3_000,
                    1_000_000L, 300L, null, null);
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            check(timedOut.status == KingLiveMeasurement.Status.TIMEOUT,
                    "proxy deadline is classified TIMEOUT, got " + timedOut.status);
            check(elapsed < 1_500L, "proxy deadline interrupts a blocked body read, elapsed=" + elapsed);
        }
        try (StallProxy proxy = new StallProxy(false)) {
            KingLiveMeasurement.Route proxyRoute = new KingLiveMeasurement.Route(proxy.proxy(), true);
            KingLiveMeasurement.Result success = KingLiveMeasurement.run(resource, resource + "/proxy-ok", config,
                    "xray", url, proxyRoute, System.currentTimeMillis(), 1_000, 1_000,
                    1_000L, 2_000L, null, null);
            check(success.status == KingLiveMeasurement.Status.OK, "a complete HTTP proxy response is measured");
            check(success.transferBytes == 2L, "proxy transfer counts payload bytes only");
        }

        KingStageBudget budget = new KingStageBudget(1, 1, 1, 1);
        KingLiveMeasurement.Result invalid = KingLiveMeasurement.run(resource, resource + "/userinfo", config,
                "xray", new URL("http://user:secret@measurement.invalid/payload"),
                new KingLiveMeasurement.Route(null, true), System.currentTimeMillis(), 1_000, 1_000,
                100L, 1_000L, null, budget);
        check(invalid.status == KingLiveMeasurement.Status.INVALID, "URL user-info is refused before network I/O");
        check(budget.used(KingStageBudget.Stage.EVIDENCE) == 0, "invalid URL does not consume EVIDENCE budget");
        check("[2001:db8::1]".equals(KingLiveMeasurement.hostAuthority("2001:db8::1")),
                "IPv6 literals are bracketed in HTTP authority fields");
        check("example.test".equals(KingLiveMeasurement.hostAuthority("example.test")),
                "DNS hostnames remain unchanged in HTTP authority fields");

        System.out.println("OK KingHttpCancellationCheck " + checks + " checks");
    }
}
