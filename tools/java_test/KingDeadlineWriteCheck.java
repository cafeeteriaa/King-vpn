package com.kingvpn.king_vpn;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;

/**
 * Session 33: the run deadline must also bound a blocked WRITE. SO_TIMEOUT applies to reads only, so a request
 * larger than the socket send buffer, sent to a peer that never reads, blocks in write. The deadline watcher must
 * close the socket and end the run near its budget. A small request never blocks, so this is the only case that
 * distinguishes "close on deadline" from "timeout on read".
 */
public final class KingDeadlineWriteCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) throws Exception {
        try (ServerSocket ss = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            Thread acceptor = new Thread(() -> {
                try {
                    // Accept and hold the connection open without reading: the client's write must back up.
                    Socket s = ss.accept();
                    Thread.sleep(20_000L);
                    s.close();
                } catch (IOException | InterruptedException ignored) {
                    // The test finishes first; nothing else to do.
                }
            }, "king-write-stall");
            acceptor.setDaemon(true);
            acceptor.start();

            // ~16 MB of path: far larger than any loopback send buffer, so the write blocks.
            StringBuilder path = new StringBuilder("/");
            while (path.length() < 16 * 1024 * 1024) path.append("abcdefghijklmnopqrstuvwxyz0123456789");
            URL url = new URL("http://127.0.0.1:" + ss.getLocalPort() + path);

            long start = System.nanoTime();
            KingLiveMeasurement.Result r = KingLiveMeasurement.run("res-w", "res-w/run-w", "cfg-w", "xray", url,
                    new KingLiveMeasurement.Route(null, true), System.currentTimeMillis(),
                    5_000, 5_000, 1_048_576L, 1_500L, null, null);
            long tookMs = (System.nanoTime() - start) / 1_000_000L;

            check(r.status != KingLiveMeasurement.Status.OK, "a blocked write never reports OK (status=" + r.status + ")");
            check(tookMs < 4_000L, "a blocked write ends near the 1.5 s deadline, not at the 20 s peer stall (took "
                    + tookMs + " ms)");
        }
        System.out.println("OK KingDeadlineWriteCheck " + checks + " checks");
    }
}
