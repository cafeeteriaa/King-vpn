package com.kingvpn.king_vpn;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Live measurement runner against a real local HTTP server (real sockets, no mocks of the transport), and the
 * fail-closed link from a live run to the verifier (session 25). Leak checks are not produced by a live run, so a
 * resource measured only this way must never reach VERIFIED.
 */
public final class KingLiveMeasurementCheck {
    private static int checks = 0;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final int BODY = 512 * 1024;

    private interface IoAction { void run() throws IOException; }

    private static void expectIOException(IoAction action, String name) {
        try {
            action.run();
            check(false, name);
        } catch (IOException expected) {
            check(true, name);
        }
    }

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static String vlessOut(String tag, String host) {
        return "{\"type\":\"vless\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}";
    }

    private static String wrap(String outbound) {
        return "{\"outbounds\":[" + outbound + "]}";
    }

    private static List<KingFailoverPlanner.Candidate> plannedFor(String resourceId, String raw, String core) {
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>();
        KingOutboundCandidates.Result oc = KingOutboundCandidates.build(resourceId, raw);
        for (KingOutboundCandidates.Candidate c : oc.candidates) {
            if (!c.valid || c.duplicate) continue;
            KingFailoverPlanner.Candidate p = c.plannerFor(core);
            if (p != null) out.add(p);
        }
        return out;
    }

    private static byte[] body(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = (byte) ('a' + (i % 26));
        return b;
    }

    /** Cancellation that reports true from its {@code n}-th call on. */
    private static KingLiveMeasurement.Cancellation cancelFrom(int n) {
        AtomicInteger calls = new AtomicInteger();
        return () -> calls.incrementAndGet() >= n;
    }

    public static void main(String[] args) throws Exception {
        try {
            check("status".equals(KingLiveMeasurement.readHeaderLine(
                    new java.io.ByteArrayInputStream(new byte[] {115, 116, 97, 116, 117, 115, 13, 10}))),
                    "HTTP lines accept strict CRLF");
        } catch (IOException e) { check(false, "HTTP lines accept strict CRLF"); }
        expectIOException(() -> KingLiveMeasurement.readHeaderLine(
                new java.io.ByteArrayInputStream(new byte[] {115, 116, 97, 116, 117, 115, 10})),
                "bare LF is rejected in HTTP lines");
        expectIOException(() -> KingLiveMeasurement.readHeaderLine(
                new java.io.ByteArrayInputStream(new byte[] {115, 116, 97, 116, 117, 115, 13, 88})),
                "bare CR is rejected in HTTP lines");
        try {
            check(KingLiveMeasurement.parseChunkSize("a;extension=value") == 10L,
                    "hex chunk size with extension is parsed");
        } catch (IOException e) { check(false, "hex chunk size with extension is parsed"); }
        expectIOException(() -> KingLiveMeasurement.parseChunkSize("+a"), "signed chunk size is rejected");
        expectIOException(() -> KingLiveMeasurement.parseChunkSize(" a"), "whitespace in chunk size is rejected");
        expectIOException(() -> KingLiveMeasurement.parseChunkSize(""), "empty chunk size is rejected");
        expectIOException(() -> KingLiveMeasurement.parseChunkSize("fffffffffffffffff"),
                "overflowing chunk size is rejected");
        check(!KingLiveMeasurement.parseResponseFraming(java.util.Arrays.asList("Content-Length: 12")).chunked,
                "content-length response framing is accepted");
        check(KingLiveMeasurement.parseResponseFraming(java.util.Arrays.asList("Transfer-Encoding: chunked")).chunked,
                "chunked response framing is accepted");
        check(KingLiveMeasurement.parseResponseFraming(java.util.Arrays.asList("X-Test: value")).contentLength == -1L,
                "response without framing retains close-delimited semantics");
        expectIOException(() -> KingLiveMeasurement.parseResponseFraming(
                java.util.Arrays.asList("Content-Length: 12", "Content-Length: 12")),
                "duplicate content-length is rejected");
        expectIOException(() -> KingLiveMeasurement.parseResponseFraming(
                java.util.Arrays.asList("Transfer-Encoding: chunked", "Content-Length: 12")),
                "transfer-encoding plus content-length is rejected");
        expectIOException(() -> KingLiveMeasurement.parseResponseFraming(
                java.util.Arrays.asList("Transfer-Encoding: notchunked")),
                "unsupported transfer-encoding is rejected");
        expectIOException(() -> KingLiveMeasurement.parseResponseFraming(
                java.util.Arrays.asList(" Content-Length: 12")),
                "obsolete folded header is rejected");
        expectIOException(() -> KingLiveMeasurement.parseResponseFraming(
                java.util.Arrays.asList("Content-Length: +12")),
                "signed content-length is rejected");

        check(KingLiveMeasurement.containsHttpControl("/safe/path?x=1") == false,
                "ordinary request target contains no HTTP controls");
        check(KingLiveMeasurement.containsHttpControl("/safe\r\nInjected: yes"),
                "CRLF in a request target is rejected");
        check(KingLiveMeasurement.containsHttpControl("host" + (char) 0 + "name"),
                "NUL in an authority is rejected");

        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService serverExecutor = Executors.newCachedThreadPool();
        server.setExecutor(serverExecutor);
        byte[] payload = body(BODY);
        server.createContext("/ok", ex -> {
            hits.incrementAndGet();
            ex.sendResponseHeaders(200, payload.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(payload); }
        });
        server.createContext("/slow", ex -> {
            hits.incrementAndGet();
            try { Thread.sleep(1_500); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
            ex.sendResponseHeaders(200, payload.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(payload); } catch (IOException ignored) { }
        });
        server.createContext("/404", ex -> { hits.incrementAndGet(); ex.sendResponseHeaders(404, -1); ex.close(); });
        server.createContext("/500", ex -> { hits.incrementAndGet(); ex.sendResponseHeaders(500, -1); ex.close(); });
        server.createContext("/redirect", ex -> {
            hits.incrementAndGet();
            ex.getResponseHeaders().add("Location", "/ok");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/empty", ex -> {
            hits.incrementAndGet();
            ex.sendResponseHeaders(200, 0);
            ex.close();
        });
        server.start();
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;
        KingLiveMeasurement.Route up = new KingLiveMeasurement.Route(null, true);
        KingLiveMeasurement.Route down = new KingLiveMeasurement.Route(null, false);
        String rid = "res-1";
        String cfg = wrap(vlessOut("lm", "lm.example"));
        KingLiveMeasurement.Result callbackFailure = KingLiveMeasurement.run(rid, rid + "/callback-error", cfg,
                "xray", new URL(base + "/ok"), up, System.currentTimeMillis(), 2_000, 2_000,
                Long.MAX_VALUE / 4, 10_000, () -> { throw new IllegalStateException("cancel callback failed"); }, null);
        check(callbackFailure.status == KingLiveMeasurement.Status.CANCELLED && hits.get() == 0,
                "throwing cancellation callback fails closed before network I/O");
        KingLiveMeasurement.Result callbackError = KingLiveMeasurement.run(rid, rid + "/callback-error-2", cfg,
                "xray", new URL(base + "/ok"), up, System.currentTimeMillis(), 2_000, 2_000,
                Long.MAX_VALUE / 4, 10_000, () -> { throw new AssertionError("cancel callback error"); }, null);
        check(callbackError.status == KingLiveMeasurement.Status.CANCELLED && hits.get() == 0,
                "cancellation callback errors also fail closed before network I/O");

        // 1. A complete live run: real bytes, runtime observed, bound to the resource and the run.
        long now = System.currentTimeMillis();
        KingLiveMeasurement.Result ok = KingLiveMeasurement.run(rid, rid + "/r1", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(ok.status == KingLiveMeasurement.Status.OK, "complete live run is OK: " + ok.detail);
        check(ok.transferBytes == BODY, "all payload bytes are counted");
        check(ok.measurement != null && ok.measurement.failure == KingTransportMeasurement.Failure.NONE,
                "successful run carries a NONE measurement");
        check(ok.measurement.runtimeObserved, "a run through a running core observes the runtime");
        check(ok.measurement.runId.equals(rid + "/r1") && ok.measurement.configKey.equals(cfg), "measurement is bound to resource and run");
        check(ok.measurement.transferNanos > 0 && ok.endedAtMs >= ok.startedAtMs, "start, end and transfer time are recorded");
        check(ok.measurement.dnsOk && ok.measurement.ipv4Resolved && !ok.measurement.ipv6Resolved, "DNS and IPv4 are reported, IPv6 is not claimed");
        check(ok.measurement.dnsLeakPassed == null && ok.measurement.ipLeakPassed == null, "leak checks are never claimed by a live run");

        // 2. The byte cap stops the run exactly.
        KingLiveMeasurement.Result capped = KingLiveMeasurement.run(rid, rid + "/r2", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, 64 * 1024, 10_000, null, null);
        check(capped.status == KingLiveMeasurement.Status.OK && capped.transferBytes == 64 * 1024, "byte cap stops the transfer at the limit");

        // 3. No running core: no request is made and no measurement exists.
        int before = hits.get();
        KingLiveMeasurement.Result noCore = KingLiveMeasurement.run(rid, rid + "/r3", cfg, "xray", new URL(base + "/ok"),
                down, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(noCore.status == KingLiveMeasurement.Status.CORE_NOT_RUNNING && noCore.measurement == null, "no running core means no measurement");
        check(hits.get() == before, "no running core means no request");

        // 4. A run id that is not bound to the resource is refused.
        before = hits.get();
        KingLiveMeasurement.Result unbound = KingLiveMeasurement.run(rid, "other/r4", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(unbound.status == KingLiveMeasurement.Status.INVALID && hits.get() == before, "unbound run id is refused before any request");

        // 5. Invalid parameters are refused.
        before = hits.get();
        KingLiveMeasurement.Result zeroTimestamp = KingLiveMeasurement.run(rid, rid + "/bad-time", cfg, "xray",
                new URL(base + "/ok"), up, 0L, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(zeroTimestamp.status == KingLiveMeasurement.Status.INVALID && hits.get() == before,
                "zero observation timestamp is refused before network I/O");
        KingLiveMeasurement.Result missingConfig = KingLiveMeasurement.run(rid, rid + "/bad-config", "",
                "xray", new URL(base + "/ok"), up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(missingConfig.status == KingLiveMeasurement.Status.INVALID && hits.get() == before,
                "empty config key is refused before network I/O");

        KingLiveMeasurement.Result zeroCap = KingLiveMeasurement.run(rid, rid + "/r5", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, 0, 10_000, null, null);
        check(zeroCap.status == KingLiveMeasurement.Status.INVALID, "zero byte cap is invalid");

        // 6. Cancellation before the run: refused, no request.
        before = hits.get();
        KingLiveMeasurement.Result pre = KingLiveMeasurement.run(rid, rid + "/r6", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, () -> true, null);
        check(pre.status == KingLiveMeasurement.Status.CANCELLED && pre.measurement == null && hits.get() == before,
                "cancellation before the run makes no request");

        // 7. Cancellation during the transfer: stops after some bytes, no measurement is kept.
        KingLiveMeasurement.Result mid = KingLiveMeasurement.run(rid, rid + "/r7", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, cancelFrom(3), null);
        check(mid.status == KingLiveMeasurement.Status.CANCELLED && mid.measurement == null, "cancellation during the transfer is reported");

        // 8. Budget: an exhausted EVIDENCE budget refuses the run before any request.
        KingStageBudget spent = new KingStageBudget(5_000, 2_000, 1, 50);
        check(spent.tryCharge(KingStageBudget.Stage.EVIDENCE, 1), "fixture spends the one EVIDENCE unit");
        before = hits.get();
        KingLiveMeasurement.Result noBudget = KingLiveMeasurement.run(rid, rid + "/r8", cfg, "xray", new URL(base + "/ok"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, spent);
        check(noBudget.status == KingLiveMeasurement.Status.BUDGET_EXHAUSTED && hits.get() == before,
                "exhausted budget refuses the run before any request");
        check(spent.refusals(KingStageBudget.Stage.EVIDENCE) == 1, "the refused run is counted");

        // 9. A successful run charges exactly one EVIDENCE unit.
        KingStageBudget fresh = new KingStageBudget(5_000, 2_000, 5, 50);
        KingLiveMeasurement.run(rid, rid + "/r9", cfg, "xray", new URL(base + "/ok"), up, now, 2_000, 2_000,
                Long.MAX_VALUE / 4, 10_000, null, fresh);
        check(fresh.used(KingStageBudget.Stage.EVIDENCE) == 1, "one EVIDENCE unit per live run");

        // 10. Read timeout is a transient TIMEOUT.
        KingLiveMeasurement.Result to = KingLiveMeasurement.run(rid, rid + "/r10", cfg, "xray", new URL(base + "/slow"),
                up, now, 2_000, 300, Long.MAX_VALUE / 4, 10_000, null, null);
        check(to.status == KingLiveMeasurement.Status.TIMEOUT && to.isTransient(), "stalled read is a transient TIMEOUT");
        check(to.measurement != null && to.measurement.failure == KingTransportMeasurement.Failure.TIMEOUT, "timeout is recorded in the measurement");

        // 11. Run deadline is enforced between chunks, even when every read succeeds.
        KingLiveMeasurement.Result dl = KingLiveMeasurement.run(rid, rid + "/r11", cfg, "xray", new URL(base + "/slow"),
                up, now, 5_000, 5_000, Long.MAX_VALUE / 4, 200, null, null);
        check(dl.status == KingLiveMeasurement.Status.TIMEOUT && dl.isTransient(), "run deadline is a transient TIMEOUT");

        // 12. Connection refused on a closed port: a transient failure.
        int closed;
        try (ServerSocket s = new ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) { closed = s.getLocalPort(); }
        KingLiveMeasurement.Result refused = KingLiveMeasurement.run(rid, rid + "/r12", cfg, "xray",
                new URL("http://127.0.0.1:" + closed + "/ok"), up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(refused.status == KingLiveMeasurement.Status.TRANSIENT_FAILURE && refused.isTransient(), "refused connection is transient");
        check(refused.measurement != null && refused.measurement.failure == KingTransportMeasurement.Failure.CONNECT,
                "refused connection is recorded as CONNECT");

        // 13. HTTP 4xx is permanent for this run; HTTP 5xx is transient; an empty payload is transient.
        KingLiveMeasurement.Result h404 = KingLiveMeasurement.run(rid, rid + "/r13", cfg, "xray", new URL(base + "/404"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(h404.status == KingLiveMeasurement.Status.PERMANENT_FAILURE && !h404.isTransient(), "HTTP 404 is a permanent failure");
        KingLiveMeasurement.Result h500 = KingLiveMeasurement.run(rid, rid + "/r14", cfg, "xray", new URL(base + "/500"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(h500.status == KingLiveMeasurement.Status.TRANSIENT_FAILURE && h500.isTransient(), "HTTP 500 is transient");
        KingLiveMeasurement.Result empty = KingLiveMeasurement.run(rid, rid + "/r15", cfg, "xray", new URL(base + "/empty"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(empty.status == KingLiveMeasurement.Status.TRANSIENT_FAILURE && empty.transferBytes == 0, "empty payload is not a success");

        // 13b. A redirect is never followed: the run would otherwise measure another server.
        KingLiveMeasurement.Result redir = KingLiveMeasurement.run(rid, rid + "/r13b", cfg, "xray", new URL(base + "/redirect"),
                up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
        check(redir.status == KingLiveMeasurement.Status.PERMANENT_FAILURE && redir.transferBytes == 0,
                "redirect is a permanent failure and no payload is read from the target");

        // 14. Fail closed: live runs alone never verify a resource, because leak checks are not produced.
        KingSelectionOwner owner = new KingSelectionOwner(true);
        String id = owner.registry().add(cfg, "xray", KingResourceRegistry.Kind.ONLINE, "live", now).resourceIds.get(0);
        List<KingFailoverPlanner.Candidate> planned = plannedFor(id, cfg, "xray");
        check(planned.size() == 1, "one planned outbound for the live fixture");
        for (int i = 0; i < 3; i++) {
            KingLiveMeasurement.Result r = KingLiveMeasurement.run(id, id + "/live-" + i, planned.get(0).config, "xray",
                    new URL(base + "/ok"), up, now, 2_000, 2_000, Long.MAX_VALUE / 4, 10_000, null, null);
            check(r.status == KingLiveMeasurement.Status.OK && r.measurement != null, "live run " + i + " succeeds");
            owner.evidence().record(r.measurement);
        }
        KingResourceVerifier.Outcome out = owner.verify(id, "xray", now, null, null);
        check(out.status == KingResourceVerifier.Status.PENDING_EVIDENCE, "live runs without leak checks stay pending");
        check(!"VERIFIED".equals(owner.registry().view(id).state), "live runs alone never produce VERIFIED");

        server.stop(0);
        serverExecutor.shutdownNow();
        System.out.println("OK KingLiveMeasurementCheck " + checks + " checks");
    }
}
