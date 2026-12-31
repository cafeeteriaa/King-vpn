package com.kingvpn.king_vpn;

import java.io.BufferedInputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.Proxy;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.List;

/**
 * One live measurement run through the active core's route (session 25).
 *
 * The run downloads real bytes through the device's VPN tunnel. The tunnel (KingTunCoordinator) routes 0.0.0.0/0 and
 * never excludes this app, so a plain socket from the app process is carried by the TUN, and the TUN is served by the
 * one active core. Production therefore uses a route with no proxy ({@code Route.proxy == null}, a direct socket that
 * the TUN carries). The caller must observe that the active core is running and pass {@code coreRunning = true}.
 * Without a running core, no run is made and no evidence is produced. A proxy route exists for tests only.
 *
 * Rules:
 *  - The run id must start with the resource id and "/", so evidence is bound to one resource and one run.
 *  - One EVIDENCE budget unit is charged before any network I/O. A cancelled run is refused before the charge.
 *  - Failures are classified: TIMEOUT, TRANSIENT_FAILURE (connect, DNS, I/O, HTTP 5xx) and PERMANENT_FAILURE
 *    (HTTP 4xx). Only the measurement carries these to the evidence; no run ever rejects a resource on its own.
 *  - Leak checks are not measured here. They stay null, so the evaluator cannot reach VERIFIED from this run alone.
 *  - The transfer runs synchronously on the caller's thread. One short-lived daemon watcher owns cancellation and
 *    deadline interruption; it is stopped and interrupted in every exit path. No scheduler or retry loop is created.
 *
 * Not measured here: IPv6 reachability and the DNS and IP leak checks, which need the device and the core.
 */
public final class KingLiveMeasurement {

    public interface Cancellation {
        boolean isCancelled();
    }

    public enum Status {
        OK, TIMEOUT, TRANSIENT_FAILURE, PERMANENT_FAILURE, CANCELLED, BUDGET_EXHAUSTED, CORE_NOT_RUNNING, INVALID
    }

    /** The transport a run goes through. {@code proxy} null means a direct socket, which the VPN tunnel carries in production. */
    public static final class Route {
        public final Proxy proxy;
        /** Observed by the caller from the core adapter right before the run. False means no run is made. */
        public final boolean coreRunning;

        public Route(Proxy proxy, boolean coreRunning) {
            this.proxy = proxy;
            this.coreRunning = coreRunning;
        }
    }

    public static final class Result {
        public final Status status;
        public final String resourceId;
        public final String runId;
        public final String coreId;
        public final long startedAtMs;
        public final long endedAtMs;
        public final long transferBytes;
        /** Null when no run was made, the run was refused, or it was cancelled before a measurement existed. */
        public final KingTransportMeasurement measurement;
        public final String detail;

        Result(Status status, String resourceId, String runId, String coreId, long startedAtMs, long endedAtMs,
               long transferBytes, KingTransportMeasurement measurement, String detail) {
            this.status = status;
            this.resourceId = resourceId;
            this.runId = runId;
            this.coreId = coreId;
            this.startedAtMs = startedAtMs;
            this.endedAtMs = endedAtMs;
            this.transferBytes = transferBytes;
            this.measurement = measurement;
            this.detail = detail;
        }

        public boolean isTransient() {
            return status == Status.TIMEOUT || status == Status.TRANSIENT_FAILURE;
        }
    }

    /** Read buffer size. Data is discarded; only the byte count is kept, so memory stays flat. */
    static final int CHUNK = 16 * 1024;

    private KingLiveMeasurement() {
    }

    /** Milliseconds left in the run, on the monotonic clock. Subtracts elapsed time; never multiplies a caller value. */
    static long remainingMs(long startNanos, long deadlineMs) {
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return deadlineMs - elapsedMs;
    }

    /** A socket timeout that never exceeds the time left and is never 0, because 0 means an infinite socket timeout. */
    static int clampTimeoutMs(int configuredMs, long remainingMs) {
        long bounded = Math.min((long) configuredMs, remainingMs);
        return (int) Math.max(1L, Math.min(bounded, (long) Integer.MAX_VALUE));
    }

    /**
     * Runs one measurement.
     *
     * @param nowMs            clock value the caller uses for freshness (recorded as observedAtMs)
     * @param connectTimeoutMs bound on connect and on response headers
     * @param readTimeoutMs    bound on each read; a stalled transfer fails with TIMEOUT
     * @param maxBytes         the run stops after this many payload bytes
     * @param deadlineMs       total wall-clock bound for the run, checked between chunks
     */
    public static Result run(String resourceId, String runId, String configKey, String coreId, URL url, Route route,
                             long nowMs, int connectTimeoutMs, int readTimeoutMs, long maxBytes, long deadlineMs,
                             Cancellation cancel, KingStageBudget budget) {
        if (resourceId == null || resourceId.isEmpty() || runId == null || !runId.startsWith(resourceId + "/")) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "run id is not bound to the resource");
        }
        if (configKey == null || configKey.isEmpty() || coreId == null || coreId.trim().isEmpty()
                || nowMs <= 0L) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs,
                    "config, core and positive observation timestamp are required");
        }
        if (url == null || route == null || connectTimeoutMs < 1 || readTimeoutMs < 1 || maxBytes < 1 || deadlineMs < 1) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "invalid run parameters");
        }
        if (!route.coreRunning) {
            return refused(Status.CORE_NOT_RUNNING, resourceId, runId, coreId, nowMs,
                    "the core is not running; no measurement is made");
        }
        if (isCancelled(cancel)) {
            return refused(Status.CANCELLED, resourceId, runId, coreId, nowMs, "cancelled before the run");
        }
        String protocol = url.getProtocol();
        if (!"http".equalsIgnoreCase(protocol) && !"https".equalsIgnoreCase(protocol)) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "only HTTP and HTTPS measurement URLs are supported");
        }
        if (url.getHost() == null || url.getHost().isEmpty() || url.getUserInfo() != null) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "measurement URL host is required and user-info is forbidden");
        }
        // The request is written to a raw socket; reject controls before they can inject HTTP lines.
        if (containsHttpControl(url.getHost()) || containsHttpControl(url.getAuthority())
                || containsHttpControl(url.getFile())) {
            return refused(Status.INVALID, resourceId, runId, coreId, nowMs,
                    "measurement URL contains an invalid HTTP control character");
        }
        if (budget != null && !budget.tryCharge(KingStageBudget.Stage.EVIDENCE, 1)) {
            return refused(Status.BUDGET_EXHAUSTED, resourceId, runId, coreId, nowMs, "EVIDENCE budget exhausted");
        }
        long start = System.nanoTime();
        return runSocket(resourceId, runId, configKey, coreId, url, route, nowMs, start,
                connectTimeoutMs, readTimeoutMs, maxBytes, deadlineMs, cancel);
    }

    private static final long WATCH_INTERVAL_MS = 20L;
    private static final int MAX_HEADER_LINE = 8192;
    private static final int MAX_HEADER_LINES = 128;

    /**
     * HTTP/HTTPS measurement over one explicitly owned socket. Direct traffic is routed by the VPN TUN;
     * optional HTTP/SOCKS proxy routes are retained for deterministic tests and diagnostics. The watcher
     * closes the underlying socket, which interrupts blocked connect/read operations for every route.
     */
    private static Result runSocket(String resourceId, String runId, String configKey, String coreId, URL url,
                                    Route route, long nowMs, long start, int connectTimeoutMs, int readTimeoutMs,
                                    long maxBytes, long deadlineMs, Cancellation cancel) {
        final AtomicBoolean done = new AtomicBoolean(false);
        final AtomicBoolean expired = new AtomicBoolean(false);
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final AtomicReference<Socket> sockRef = new AtomicReference<>();
        Thread watcher = new Thread(() -> {
            try {
                while (!done.get()) {
                    if (isCancelled(cancel)) {
                        cancelled.set(true);
                        closeQuietly(sockRef);
                        return;
                    }
                    if (remainingMs(start, deadlineMs) <= 0L) {
                        expired.set(true);
                        closeQuietly(sockRef);
                        return;
                    }
                    Thread.sleep(WATCH_INTERVAL_MS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (RuntimeException e) {
                // A faulty cancellation callback must not strand a blocked socket until its full timeout.
                closeQuietly(sockRef);
            }
        }, "king-run-watch");
        long bytes = 0L;
        long headersNanos = -1L;
        Socket socket = null;
        try {
            // Thread setup can be denied by the runtime's security policy. Keep it inside the
            // measured failure boundary so a watcher-start failure becomes an explicit outcome.
            watcher.setDaemon(true);
            watcher.start();
            if (remainingMs(start, deadlineMs) <= 0L) {
                return finish(Status.TIMEOUT, resourceId, runId, configKey, coreId, route, nowMs, start,
                        0L, headersNanos, KingTransportMeasurement.Failure.TIMEOUT, "run deadline before connect", false);
            }
            String host = url.getHost();
            boolean https = "https".equalsIgnoreCase(url.getProtocol());
            int port = url.getPort() == -1 ? (https ? 443 : 80) : url.getPort();
            Proxy proxy = route.proxy;
            boolean httpProxy = proxy != null && proxy.type() == Proxy.Type.HTTP;
            if (proxy != null && proxy.type() != Proxy.Type.DIRECT && proxy.type() != Proxy.Type.HTTP
                    && proxy.type() != Proxy.Type.SOCKS) {
                return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "unsupported proxy type");
            }
            socket = (proxy != null && proxy.type() == Proxy.Type.SOCKS) ? new Socket(proxy) : new Socket();
            sockRef.set(socket);
            InetSocketAddress connectAddress;
            if (httpProxy) {
                if (!(proxy.address() instanceof InetSocketAddress)) {
                    return refused(Status.INVALID, resourceId, runId, coreId, nowMs, "HTTP proxy address must be an internet socket address");
                }
                connectAddress = (InetSocketAddress) proxy.address();
            } else if (proxy != null && proxy.type() == Proxy.Type.SOCKS) {
                connectAddress = InetSocketAddress.createUnresolved(host, port);
            } else {
                connectAddress = new InetSocketAddress(host, port);
            }
            socket.connect(connectAddress, clampTimeoutMs(connectTimeoutMs, remainingMs(start, deadlineMs)));
            socket.setSoTimeout(clampTimeoutMs(readTimeoutMs, remainingMs(start, deadlineMs)));

            if (httpProxy && https) {
                OutputStream proxyOut = socket.getOutputStream();
                String authority = hostAuthority(host) + ":" + port;
                proxyOut.write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority
                        + "\r\nProxy-Connection: keep-alive\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                proxyOut.flush();
                InputStream proxyIn = new BufferedInputStream(socket.getInputStream());
                String connectStatus = readHeaderLine(proxyIn);
                String[] connectParts = connectStatus.split(" ");
                if (connectParts.length < 2 || !connectParts[0].startsWith("HTTP/")) {
                    throw new IOException("malformed proxy CONNECT response");
                }
                int connectCode;
                try { connectCode = Integer.parseInt(connectParts[1]); }
                catch (NumberFormatException e) { throw new IOException("malformed proxy CONNECT status"); }
                for (int lines = 0; ; lines++) {
                    if (lines > MAX_HEADER_LINES) throw new IOException("too many proxy CONNECT headers");
                    if (readHeaderLine(proxyIn).isEmpty()) break;
                }
                if (connectCode != 200) {
                    return finish(connectCode >= 500 ? Status.TRANSIENT_FAILURE : Status.PERMANENT_FAILURE,
                            resourceId, runId, configKey, coreId, route, nowMs, start, 0L, -1L,
                            KingTransportMeasurement.Failure.CONNECT, "proxy CONNECT HTTP " + connectCode, false);
                }
            }

            if (https) {
                javax.net.ssl.SSLSocketFactory factory = (javax.net.ssl.SSLSocketFactory)
                        javax.net.ssl.SSLSocketFactory.getDefault();
                javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) factory.createSocket(socket, host, port, true);
                javax.net.ssl.SSLParameters sslParameters = tls.getSSLParameters();
                sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(sslParameters);
                tls.setSoTimeout(clampTimeoutMs(readTimeoutMs, remainingMs(start, deadlineMs)));
                sockRef.set(tls);
                tls.startHandshake();
                socket = tls;
            }

            String path = url.getFile().isEmpty() ? "/" : url.getFile();
            String requestTarget = httpProxy && !https ? url.getProtocol() + "://" + url.getAuthority() + path : path;
            String hostHeader = hostAuthority(host) + ((https && port == 443) || (!https && port == 80) ? "" : ":" + port);
            OutputStream out = socket.getOutputStream();
            String request = "GET " + requestTarget + " HTTP/1.1\r\nHost: " + hostHeader
                    + "\r\nConnection: close\r\nAccept: */*\r\nUser-Agent: KING-VPN-Measurement/1\r\n\r\n";
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            InputStream in = new BufferedInputStream(socket.getInputStream());
            String statusLine = readHeaderLine(in);
            String[] parts = statusLine.split(" ");
            if (parts.length < 2 || !parts[0].startsWith("HTTP/")) throw new IOException("malformed status line");
            int code;
            try { code = Integer.parseInt(parts[1]); }
            catch (NumberFormatException e) { throw new IOException("malformed status code"); }
            List<String> responseHeaders = new java.util.ArrayList<>();
            for (int lines = 0; ; lines++) {
                if (lines > MAX_HEADER_LINES) throw new IOException("too many response headers");
                String header = readHeaderLine(in);
                if (header.isEmpty()) break;
                responseHeaders.add(header);
            }
            ResponseFraming framing = parseResponseFraming(responseHeaders);
            boolean chunked = framing.chunked;
            long contentLength = framing.contentLength;
            headersNanos = System.nanoTime() - start;
            if (code >= 300 && code < 400) {
                return finish(Status.PERMANENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start,
                        0L, headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "redirect not followed: HTTP " + code, false);
            }
            if (code >= 400 && code < 500) {
                return finish(Status.PERMANENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start,
                        0L, headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "HTTP " + code, false);
            }
            if (code >= 500) {
                return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start,
                        0L, headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "HTTP " + code, false);
            }

            byte[] buf = new byte[CHUNK];
            long chunkLeft = -1L;
            while (bytes < maxBytes && (chunked || contentLength < 0L || bytes < contentLength)) {
                if (isCancelled(cancel)) {
                    return refused(Status.CANCELLED, resourceId, runId, coreId, nowMs, "cancelled during the transfer");
                }
                long left = remainingMs(start, deadlineMs);
                if (left <= 0L) {
                    return finish(Status.TIMEOUT, resourceId, runId, configKey, coreId, route, nowMs, start,
                            bytes, headersNanos, KingTransportMeasurement.Failure.TIMEOUT, "run deadline", false);
                }
                socket.setSoTimeout(clampTimeoutMs(readTimeoutMs, left));
                if (chunked) {
                    if (chunkLeft < 0L) {
                        chunkLeft = parseChunkSize(readHeaderLine(in));
                        if (chunkLeft == 0L) {
                            for (int t = 0; ; t++) {
                                if (t > MAX_HEADER_LINES) throw new IOException("too many trailer lines");
                                if (readHeaderLine(in).isEmpty()) break;
                            }
                            break;
                        }
                    }
                    int want = (int) Math.min(Math.min((long) buf.length, chunkLeft), maxBytes - bytes);
                    int n = in.read(buf, 0, want);
                    if (n < 0) throw new IOException("connection closed inside a chunk");
                    bytes += n;
                    chunkLeft -= n;
                    if (chunkLeft == 0L) {
                        if (!readHeaderLine(in).isEmpty()) throw new IOException("malformed chunk terminator");
                        chunkLeft = -1L;
                    }
                } else {
                    long remainingPayload = contentLength < 0L ? maxBytes - bytes : Math.min(maxBytes - bytes, contentLength - bytes);
                    int n = in.read(buf, 0, (int) Math.min((long) buf.length, remainingPayload));
                    if (n < 0) {
                        if (contentLength >= 0L && bytes < contentLength) throw new IOException("truncated response body");
                        break;
                    }
                    bytes += n;
                }
            }
            if (bytes == 0L) {
                return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start,
                        0L, headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "empty payload", false);
            }
            return finish(Status.OK, resourceId, runId, configKey, coreId, route, nowMs, start, bytes, headersNanos,
                    KingTransportMeasurement.Failure.NONE, "transfer complete", true);
        } catch (SocketTimeoutException e) {
            if (cancelled.get()) {
                return refused(Status.CANCELLED, resourceId, runId, coreId, nowMs, "cancelled during the transfer");
            }
            return finish(Status.TIMEOUT, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.TIMEOUT, expired.get() ? "run deadline" : "timeout", false);
        } catch (UnknownHostException e) {
            return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.DNS, "dns", false);
        } catch (ConnectException e) {
            return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.CONNECT, "connect refused", false);
        } catch (javax.net.ssl.SSLException e) {
            if (cancelled.get()) {
                return refused(Status.CANCELLED, resourceId, runId, coreId, nowMs, "cancelled during TLS");
            }
            if (expired.get() || remainingMs(start, deadlineMs) <= 0L) {
                return finish(Status.TIMEOUT, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                        headersNanos, KingTransportMeasurement.Failure.TIMEOUT, "run deadline during TLS", false);
            }
            return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.TLS, "tls: " + e.getClass().getSimpleName(), false);
        } catch (IOException e) {
            if (cancelled.get()) {
                return refused(Status.CANCELLED, resourceId, runId, coreId, nowMs, "cancelled during the transfer");
            }
            if (expired.get() || remainingMs(start, deadlineMs) <= 0L) {
                return finish(Status.TIMEOUT, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                        headersNanos, KingTransportMeasurement.Failure.TIMEOUT, "run deadline", false);
            }
            return finish(Status.TRANSIENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "io: " + e.getClass().getSimpleName(), false);
        } catch (RuntimeException e) {
            return finish(Status.PERMANENT_FAILURE, resourceId, runId, configKey, coreId, route, nowMs, start, bytes,
                    headersNanos, KingTransportMeasurement.Failure.TRANSPORT, "unexpected: " + e.getClass().getSimpleName(), false);
        } finally {
            done.set(true);
            watcher.interrupt();
            closeQuietly(sockRef);
        }
    }

    private static boolean isCancelled(Cancellation cancel) {
        if (cancel == null) return false;
        try {
            return cancel.isCancelled();
        } catch (RuntimeException | AssertionError callbackFailure) {
            // A broken cancellation callback fails closed; the caller will not keep network work alive.
            return true;
        }
    }

    static boolean containsHttpControl(String value) {
        if (value == null) return true;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7f) return true;
        }
        return false;
    }

    /** Brackets IPv6 literals when they are written into HTTP Host/CONNECT authority fields. */
    static String hostAuthority(String host) {
        if (host == null || host.isEmpty()) throw new IllegalArgumentException("host is required");
        return host.indexOf(':') >= 0 && !(host.startsWith("[") && host.endsWith("]")) ? "[" + host + "]" : host;
    }

    static final class ResponseFraming {
        final boolean chunked;
        final long contentLength;
        ResponseFraming(boolean chunked, long contentLength) {
            this.chunked = chunked;
            this.contentLength = contentLength;
        }
    }

    /** Strictly validates response framing to avoid ambiguous or unbounded HTTP body parsing. */
    static ResponseFraming parseResponseFraming(List<String> headers) throws IOException {
        boolean chunked = false;
        boolean transferEncodingSeen = false;
        boolean contentLengthSeen = false;
        long contentLength = -1L;
        if (headers == null) throw new IOException("missing response headers");
        for (String line : headers) {
            if (line == null || line.isEmpty() || line.charAt(0) == ' ' || line.charAt(0) == 9) {
                throw new IOException("malformed or folded response header");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) throw new IOException("malformed response header");
            String name = line.substring(0, colon);
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                boolean token = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
                        || (c >= 'a' && c <= 'z') || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
                if (!token) throw new IOException("invalid response header name");
            }
            String value = line.substring(colon + 1).trim();
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if ((c < 0x20 && c != 9) || c == 0x7f) throw new IOException("invalid response header value");
            }
            if ("content-length".equalsIgnoreCase(name)) {
                if (contentLengthSeen || value.isEmpty()) throw new IOException("duplicate or empty content length");
                contentLengthSeen = true;
                for (int i = 0; i < value.length(); i++) {
                    if (value.charAt(i) < '0' || value.charAt(i) > '9') throw new IOException("invalid content length");
                }
                try { contentLength = Long.parseLong(value); }
                catch (NumberFormatException e) { throw new IOException("content length overflow"); }
            } else if ("transfer-encoding".equalsIgnoreCase(name)) {
                if (transferEncodingSeen || !"chunked".equalsIgnoreCase(value)) {
                    throw new IOException("unsupported or duplicate transfer encoding");
                }
                transferEncodingSeen = true;
                chunked = true;
            }
        }
        if (chunked && contentLengthSeen) throw new IOException("ambiguous response framing");
        return new ResponseFraming(chunked, contentLength);
    }

    /** One CRLF-terminated header line, bounded in length. EOF or an over-long line is an I/O failure. */
    static String readHeaderLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        while (true) {
            int c = in.read();
            if (c < 0) throw new IOException("connection closed in headers");
            if (c == '\r') {
                if (in.read() != '\n') throw new IOException("malformed line terminator");
                return sb.toString();
            }
            if (c == '\n') throw new IOException("bare LF in HTTP line");
            if ((c < 0x20 && c != '\t') || c == 0x7f) {
                throw new IOException("control character in HTTP line");
            }
            if (sb.length() >= MAX_HEADER_LINE) throw new IOException("header line too long");
            sb.append((char) c);
        }
    }

    /** Size of one chunk from its hex size line; chunk extensions after ';' are ignored. */
    static long parseChunkSize(String line) throws IOException {
        if (line == null) throw new IOException("missing chunk size");
        int semi = line.indexOf(';');
        String hex = semi >= 0 ? line.substring(0, semi) : line;
        if (hex.isEmpty()) throw new IOException("empty chunk size");
        for (int i = 0; i < hex.length(); i++) {
            char c = hex.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                throw new IOException("malformed chunk size");
            }
        }
        try {
            return Long.parseLong(hex, 16);
        } catch (NumberFormatException e) {
            throw new IOException("chunk size overflow");
        }
    }

    private static void closeQuietly(AtomicReference<Socket> ref) {
        Socket s = ref.get();
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
                // Already closed: nothing left to release.
            }
        }
    }

    private static Result refused(Status s, String resourceId, String runId, String coreId, long nowMs, String detail) {
        return new Result(s, resourceId, runId, coreId, nowMs, nowMs, 0L, null, detail);
    }

    private static Result finish(Status s, String resourceId, String runId, String configKey, String coreId, Route route,
                                 long nowMs, long startNanos, long bytes, long headersNanos,
                                 KingTransportMeasurement.Failure failure, String detail, boolean success) {
        long elapsed = System.nanoTime() - startNanos;
        double latencyMs = headersNanos < 0 ? Double.NaN : headersNanos / 1_000_000.0;
        boolean connected = headersNanos >= 0;
        // DNS succeeded unless the failure is DNS itself. IPv6 is not measured here, so it is reported as not resolved.
        boolean dnsOk = failure != KingTransportMeasurement.Failure.DNS;
        KingTransportMeasurement m = new KingTransportMeasurement(configKey, coreId, runId, nowMs, failure,
                latencyMs, bytes, (success || bytes > 0L) ? Math.max(1L, elapsed) : 0L, 1, connected ? 0 : 1,
                // Bytes moved on a failed or timed-out run still took time; the constructor rejects bytes without it.
                dnsOk, false, dnsOk, route.coreRunning,
                null, null);
        // Round elapsed milliseconds upward so a result that crosses its deadline by a fraction of a
        // millisecond cannot be rounded back into the allowed window by integer truncation.
        long elapsedMs = elapsed / 1_000_000L + (elapsed % 1_000_000L == 0L ? 0L : 1L);
        return new Result(s, resourceId, runId, coreId, nowMs, KingDeadlineMath.addSaturated(nowMs, elapsedMs), bytes, m, detail);
    }
}
