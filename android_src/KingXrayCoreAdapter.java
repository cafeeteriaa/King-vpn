package com.kingvpn.king_vpn;

import android.app.Service;

import org.kingvpn.xray.go.Seq;

import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import dev.amirzr.flutter_v2ray_client.v2ray.utils.V2rayConfig;

import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Xray/libv2ray implementation behind the KING core boundary.
 * This adapter never creates a VPN service or a TUN descriptor; both remain owned
 * by KingVpnService and are passed in by the single service lifecycle.
 *
 * Ownership contract (one owner per concern):
 *  - State: KingCoreLifecycle is the only source of truth for this adapter's state.
 *    It has its own monitor; every transition goes through it.
 *  - Start request and commit: start() under startLock (tryLock; a second start is refused,
 *    never queued). The commit uses the attempt id; a cancelled attempt cannot commit.
 *  - Stop request: stop() under stopLock. Cancellation is recorded immediately by
 *    lifecycle.requestStop() inside publishLock, without waiting for any native call.
 *  - Publication: publishLock is held only for short decisions (pending check, beginStart,
 *    publishing an in-flight future, spawning the stop). It is never held while waiting.
 *  - Native execution: every native call runs on a daemon worker and is awaited with a
 *    deadline. Only one mutating call (start or stop) is in flight at a time, and a state
 *    query is never issued while one is in flight. Read-only queries are coalesced so at most
 *    one query worker exists at a time.
 *  - Release: a deadline, an interrupt, a cancellation or a failed query is never a verified
 *    stop. Only a fresh state read after stopCore returned allows STOPPED.
 *  - Restart: KingStartBackoff defers automatic starts after failures; a stop is never deferred.
 *
 * Lock order: startLock -> publishLock -> lifecycle (internal) -> backoff (internal).
 *             stopLock  -> publishLock -> lifecycle.
 *             queryLock is a leaf. No path takes a lock while holding a leaf.
 */
final class KingXrayCoreAdapter implements KingCoreAdapter {
    /** Provisional deadlines (not measured evidence); configurable through the 6-arg constructor. */
    static final long DEFAULT_START_DEADLINE_MS = 30_000L;
    static final long DEFAULT_STOP_DEADLINE_MS = 15_000L;
    static final long DEFAULT_QUERY_DEADLINE_MS = 5_000L;

    /** Injected time source, so backoff decisions are deterministic in tests. */
    interface Clock { long nowMs(); }

    /** One native call. Returns a boolean result (start: started; stop: still running; query: running). */
    interface NativeCall { boolean call() throws Exception; }

    /** Starts adapter workers; package-private injection keeps thread-failure tests out of production state. */
    interface WorkerStarter { void start(Thread worker); }

    private static final Object WIRE_LOCK = new Object();
    /** Set only after setUpListener returns successfully; failed setup is retryable. */
    private static volatile boolean nativeControllerInitialized;

    private final V2rayCoreManager manager = V2rayCoreManager.getInstance();
    private final Service service;
    private final V2rayServicesListener listener;
    private final KingCoreLifecycle lifecycle = new KingCoreLifecycle();
    /** Native observations are generation-scoped and never inferred from deadlines or failures. */
    private final KingXrayEvidenceLedger nativeEvidence = new KingXrayEvidenceLedger();
    private volatile long nativeEvidenceGeneration = 0L;
    private final KingStartBackoff backoff = new KingStartBackoff();
    private final ReentrantLock startLock = new ReentrantLock();
    private final ReentrantLock stopLock = new ReentrantLock();
    private final ReentrantLock publishLock = new ReentrantLock();
    private final Object queryLock = new Object();
    private final AtomicInteger pendingNative = new AtomicInteger();
    private final AtomicInteger workersStarted = new AtomicInteger();
    private final Clock clock;
    private final WorkerStarter workerStarter;
    private final long startDeadlineMs;
    private final long stopDeadlineMs;
    private final long queryDeadlineMs;

    /** Mutating calls. Written only under publishLock; read without it for waiting. */
    private volatile FutureTask<Boolean> inFlightStart;
    private volatile FutureTask<Boolean> inFlightStop;
    /** Shared read-only query. Guarded by queryLock. */
    private FutureTask<Boolean> inFlightQuery;

    private volatile boolean listenerBound;
    private volatile String lastDiagnostic = "";

    KingXrayCoreAdapter(Service service, V2rayServicesListener listener) {
        this(service, listener, System::currentTimeMillis,
                DEFAULT_START_DEADLINE_MS, DEFAULT_STOP_DEADLINE_MS, DEFAULT_QUERY_DEADLINE_MS,
                new WorkerStarter() {
                    @Override public void start(Thread worker) { worker.start(); }
                });
    }

    KingXrayCoreAdapter(Service service, V2rayServicesListener listener, Clock clock,
                        long startDeadlineMs, long stopDeadlineMs, long queryDeadlineMs) {
        this(service, listener, clock, startDeadlineMs, stopDeadlineMs, queryDeadlineMs,
                new WorkerStarter() {
                    @Override public void start(Thread worker) { worker.start(); }
                });
    }

    KingXrayCoreAdapter(Service service, V2rayServicesListener listener, Clock clock,
                        long startDeadlineMs, long stopDeadlineMs, long queryDeadlineMs,
                        WorkerStarter workerStarter) {
        if (service == null || listener == null) {
            throw new IllegalArgumentException("service and listener are required");
        }
        if (clock == null || workerStarter == null || startDeadlineMs <= 0L
                || stopDeadlineMs <= 0L || queryDeadlineMs <= 0L) {
            throw new IllegalArgumentException("clock, worker starter, and positive deadlines are required");
        }
        this.service = service;
        this.listener = listener;
        this.clock = clock;
        this.workerStarter = workerStarter;
        this.startDeadlineMs = startDeadlineMs;
        this.stopDeadlineMs = stopDeadlineMs;
        this.queryDeadlineMs = queryDeadlineMs;
    }

    /**
     * Initialize the gomobile controller once per process, but never latch a failed
     * initialization. A recreated Android service always refreshes its own context
     * and listener separately in refreshListener().
     */
    boolean wireOnce() {
        synchronized (WIRE_LOCK) {
            try {
                Seq.setContext(service);
                if (!nativeControllerInitialized) {
                    manager.setUpListener(service);
                    nativeControllerInitialized = true;
                }
                manager.v2rayServicesListener = listener;
                listenerBound = true;
                lastDiagnostic = "";
                return true;
            } catch (Throwable failure) {
                listenerBound = false;
                lastDiagnostic = describe("Xray listener/controller initialization failed", failure);
                return false;
            }
        }
    }

    /**
     * Rebind the current VpnService without rebuilding the process-wide controller.
     * Do not call setUpListener here: the process-wide controller is initialized once in wireOnce().
     */
    boolean refreshListener() {
        // onCreate may have observed a transient JNI/controller initialization
        // failure. Do not mark the listener as usable until the controller exists.
        if (!nativeControllerInitialized) return wireOnce();
        synchronized (WIRE_LOCK) {
            try {
                Seq.setContext(service);
                manager.v2rayServicesListener = listener;
                listenerBound = true;
                lastDiagnostic = "";
                return true;
            } catch (Throwable failure) {
                listenerBound = false;
                lastDiagnostic = describe("Xray service listener refresh failed", failure);
                return false;
            }
        }
    }

    String diagnostic() { return lastDiagnostic; }

    @Override
    public String id() { return "xray"; }

    /** Current adapter-level lifecycle state, for diagnostics and host decisions. */
    @Override
    public String lifecycleState() { return lifecycle.state().name(); }

    /** Native calls issued and not yet returned (mutating and query, including timed-out ones). */
    int pendingNativeOps() { return pendingNative.get(); }

    /** Number of native worker threads created by this adapter. */
    int workersStarted() { return workersStarted.get(); }

    /** Immutable latest native observation; UNKNOWN is not proof of a stopped runtime. */
    KingXrayEvidenceLedger.Snapshot nativeEvidenceSnapshot() { return nativeEvidence.snapshot(); }
    long nativeEvidenceGeneration() { return nativeEvidenceGeneration; }

    /** Fresh, generation-matched STOPPED evidence only; this adapter does not own the TUN. */
    boolean hasFreshStoppedEvidence(long maxAgeNanos) {
        return nativeEvidence.authorizesTunRelease(nativeEvidenceGeneration,
                System.nanoTime(), maxAgeNanos);
    }

    /** Restart backoff failure count, for diagnostics and tests. */
    int restartFailures() { return backoff.failures(); }

    private static String describe(String prefix, Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.trim().isEmpty()) message = failure.getClass().getSimpleName();
        if (message.length() > 240) message = message.substring(0, 240);
        return prefix + ": " + message;
    }

    /** Wraps a native call so that its pending count is released when the call really returns. */
    private FutureTask<Boolean> wrap(final NativeCall call) {
        return new FutureTask<Boolean>(new Callable<Boolean>() {
            @Override public Boolean call() throws Exception {
                try {
                    return call.call();
                } finally {
                    pendingNative.decrementAndGet();
                }
            }
        });
    }

    /** Starts a wrapped call on its own daemon worker. The pending count rises here. */
    private void launch(FutureTask<Boolean> task, String name) {
        pendingNative.incrementAndGet();
        Thread worker = new Thread(task, name);
        worker.setDaemon(true);
        workersStarted.incrementAndGet();
        try {
            workerStarter.start(worker);
        } catch (Throwable startError) {
            pendingNative.decrementAndGet();
            task.cancel(false);
            throw new IllegalStateException("could not start native worker", startError);
        }
    }

    /** Waits for a task result with a deadline; unwraps the native exception. */
    private static boolean await(FutureTask<Boolean> task, long deadlineMs) throws Exception {
        try {
            return task.get(deadlineMs, TimeUnit.MILLISECONDS);
        } catch (ExecutionException wrapped) {
            Throwable cause = wrapped.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw wrapped;
        }
    }

    /** True when a start or stop is published and not yet finished. Caller holds publishLock or accepts a race. */
    private boolean mutatingPending() {
        FutureTask<Boolean> s = inFlightStart;
        FutureTask<Boolean> p = inFlightStop;
        return (s != null && !s.isDone()) || (p != null && !p.isDone());
    }

    /**
     * Native state, read with the query deadline. Throws when the state is unknown: while a
     * start or stop is in flight, a timed-out query, or a failed query. An unknown state is
     * never reported as "stopped".
     */
    @Override
    public boolean isRunning() {
        final long evidenceEpoch = nativeEvidenceGeneration;
        if (mutatingPending()) {
            lastDiagnostic = "Xray state unknown: native start or stop in flight";
            throw new IllegalStateException(lastDiagnostic);
        }
        FutureTask<Boolean> query;
        synchronized (queryLock) {
            if (inFlightQuery == null || inFlightQuery.isDone()) {
                inFlightQuery = wrap(new NativeCall() {
                    @Override public boolean call() { return manager.isV2rayCoreRunning(); }
                });
                launch(inFlightQuery, "king-xray-query");
            }
            query = inFlightQuery;
        }
        try {
            boolean running = await(query, queryDeadlineMs);
            nativeEvidence.record(evidenceEpoch,
                    running ? KingXrayEvidenceLedger.State.RUNNING : KingXrayEvidenceLedger.State.STOPPED,
                    System.nanoTime(), "native running-state query");
            return running;
        } catch (TimeoutException timeout) {
            nativeEvidence.record(evidenceEpoch, KingXrayEvidenceLedger.State.UNKNOWN,
                    System.nanoTime(), "native running-state query deadline exceeded");
            lastDiagnostic = "Xray running-state query deadline exceeded: state unknown";
            throw new IllegalStateException(lastDiagnostic, timeout);
        } catch (RuntimeException failure) {
            nativeEvidence.record(evidenceEpoch, KingXrayEvidenceLedger.State.UNKNOWN,
                    System.nanoTime(), "native running-state query failed");
            lastDiagnostic = describe("Xray running-state query failed", failure);
            throw failure;
        } catch (Error failure) {
            nativeEvidence.record(evidenceEpoch, KingXrayEvidenceLedger.State.UNKNOWN,
                    System.nanoTime(), "native running-state query failed");
            lastDiagnostic = describe("Xray running-state query failed", failure);
            throw failure;
        } catch (Exception failure) {
            nativeEvidence.record(evidenceEpoch, KingXrayEvidenceLedger.State.UNKNOWN,
                    System.nanoTime(), "native running-state query failed");
            lastDiagnostic = describe("Xray running-state query failed", failure);
            throw new IllegalStateException(lastDiagnostic, failure);
        }
    }

    /**
     * If the lifecycle is UNCERTAIN, try to clear it with fresh native evidence. Returns true
     * only when the runtime is verifiably stopped afterwards. Caller holds startLock.
     */
    private boolean recoverIfUncertain() {
        if (!"UNCERTAIN".equals(lifecycle.state().name())) return true;
        final boolean stillRunning;
        try {
            stillRunning = isRunning();
        } catch (Throwable failure) {
            lastDiagnostic = "Xray state still unknown; start refused: " + lastDiagnostic;
            return false;
        }
        if (lifecycle.confirmNativeStopped(stillRunning)) return true;
        lastDiagnostic = "Xray native runtime still running; start refused";
        return false;
    }

    @Override
    public boolean start(KingCoreSession session, int tunFd) {
        if (session == null || session.config == null || session.config.trim().isEmpty()) {
            lastDiagnostic = "Xray start refused: empty core session/config";
            return false;
        }
        if (tunFd < 0) {
            lastDiagnostic = "Xray start refused: invalid borrowed TUN descriptor";
            return false;
        }
        if (!startLock.tryLock()) {
            lastDiagnostic = "Xray start refused: another start is already in progress";
            return false;
        }
        try {
            return startUnderLock(session, tunFd);
        } finally {
            startLock.unlock();
        }
    }

    private boolean startUnderLock(KingCoreSession session, int tunFd) {
        if (!listenerBound && !refreshListener()) return false;
        if (pendingNative.get() > 0) {
            lastDiagnostic = "Xray start refused: a native call from an earlier attempt is still pending";
            return false;
        }
        final long now = clock.nowMs();
        if (!backoff.allowedAt(now)) {
            lastDiagnostic = "Xray start deferred by restart backoff: retry in "
                    + backoff.retryAfterMs(now) + " ms; last failure: " + backoff.lastReason();
            return false;
        }
        if (!recoverIfUncertain()) return false;
        final String busy = lifecycle.state().name();
        if ("STARTING".equals(busy) || "RUNNING".equals(busy) || "STOPPING".equals(busy)) {
            lastDiagnostic = "Xray start refused: runtime busy in state " + busy;
            return false;
        }

        final V2rayConfig config = new V2rayConfig();
        config.V2RAY_FULL_JSON_CONFIG = session.config;
        config.REMARK = session.remark;
        config.CONNECTED_V2RAY_SERVER_ADDRESS = session.serverAddress;
        config.CONNECTED_V2RAY_SERVER_PORT = session.serverPort;
        config.APPLICATION_NAME = "King VPN";
        config.NOTIFICATION_DISCONNECT_BUTTON_NAME = "قطع";
        config.ENABLE_TRAFFIC_STATICS = true;
        final FutureTask<Boolean> task = wrap(new NativeCall() {
            @Override public boolean call() { return manager.startCore(config, tunFd); }
        });

        // Step 1 (publishLock, short): claim the attempt. STARTING is ours from here on.
        final long attempt;
        publishLock.lock();
        try {
            if (pendingNative.get() > 0 || mutatingPending()) {
                lastDiagnostic = "Xray start refused: a native call is still pending";
                return false;
            }
            if (!lifecycle.beginStart()) {
                lastDiagnostic = "Xray start refused: " + lifecycle.lastReason();
                return false;
            }
            attempt = lifecycle.currentAttempt();
            nativeEvidenceGeneration = nativeEvidence.beginGeneration();
        } finally {
            publishLock.unlock();
        }

        // Step 2 (no lock held): read-only pre-start check. Every refusal below resolves STARTING.
        try {
            if (isRunning()) {
                lifecycle.startFailed(attempt, false, "native core already running");
                lastDiagnostic = "Xray start refused: native core already running";
                return false;
            }
        } catch (Throwable failure) {
            lifecycle.startFailed(attempt, false, describe("Xray pre-start state unknown", failure));
            lastDiagnostic = describe("Xray pre-start state unknown; start refused", failure);
            return false;
        }

        // Step 3 (publishLock, short): publish the in-flight call unless stop cancelled us meanwhile.
        publishLock.lock();
        try {
            if (lifecycle.currentAttempt() != attempt) {
                lastDiagnostic = "Xray start cancelled by stop before launch";
                return false;
            }
            if (pendingNative.get() > 0 || mutatingPending()) {
                lifecycle.startFailed(attempt, false, "native call pending before launch");
                lastDiagnostic = "Xray start refused: a native call is still pending";
                return false;
            }
            inFlightStart = task;
        } finally {
            publishLock.unlock();
        }
        try {
            launch(task, "king-xray-start");
        } catch (IllegalStateException launchFailure) {
            // The worker never existed, so the native start never ran and no runtime exists:
            // the stop is verifiable. Leaving STARTING here would refuse every later start.
            Throwable cause = launchFailure.getCause() != null ? launchFailure.getCause() : launchFailure;
            final String reason = describe("could not start native worker", cause);
            final boolean current = lifecycle.currentAttempt() == attempt;
            lifecycle.startFailed(attempt, true, reason);
            if (current) backoff.recordFailure(clock.nowMs(), reason);
            lastDiagnostic = reason;
            return false;
        }
        try {
            final boolean started = await(task, startDeadlineMs);
            if (started) {
                nativeEvidence.record(nativeEvidenceGeneration, KingXrayEvidenceLedger.State.RUNNING,
                        System.nanoTime(), "native startCore returned true");
                if (lifecycle.startSucceeded(attempt)) {
                    backoff.recordSuccess();
                    lastDiagnostic = "";
                    return true;
                }
                // Stop cancelled this attempt while the native start ran. Stop owns the teardown.
                lastDiagnostic = "Xray start cancelled by stop; native teardown owned by stop";
                return false;
            }
            return failedStart(attempt, "Xray native startCore returned false", true);
        } catch (TimeoutException timeout) {
            // The native start may still complete. Its outcome is unknown: UNCERTAIN. The late
            // result is discarded; no caller waits for it and it cannot commit (attempt is stale).
            final boolean current = lifecycle.currentAttempt() == attempt;
            lifecycle.startFailed(attempt, false, "start deadline exceeded");
            if (current) backoff.recordFailure(clock.nowMs(), "start deadline exceeded");
            lastDiagnostic = "Xray start deadline exceeded: native outcome unverified (UNCERTAIN)";
            return false;
        } catch (Throwable failure) {
            return failedStart(attempt, describe("Xray native startCore failed", failure), true);
        }
    }

    /**
     * Records a failed start. The runtime is FAILED only when a fresh query confirms it stopped;
     * otherwise UNCERTAIN. A cancelled attempt changes nothing and is not a restart failure.
     */
    private boolean failedStart(long attempt, String reason, boolean queryAllowed) {
        final boolean current = attempt != 0L && lifecycle.currentAttempt() == attempt;
        boolean confirmedStopped = false;
        if (queryAllowed) {
            try {
                confirmedStopped = !isRunning();
            } catch (Throwable stateError) {
                confirmedStopped = false;
            }
        }
        lifecycle.startFailed(attempt, confirmedStopped, reason);
        if (current) backoff.recordFailure(clock.nowMs(), reason);
        lastDiagnostic = reason;
        return false;
    }

    /** Polls until the blocker is done and no native call is pending, or until the deadline. */
    private boolean awaitIdle(FutureTask<Boolean> blocker, long untilMs) throws InterruptedException {
        while ((blocker != null && !blocker.isDone()) || pendingNative.get() > 0) {
            if (System.currentTimeMillis() >= untilMs) return false;
            Thread.sleep(5L);
        }
        return true;
    }

    @Override
    public void stop() {
        stopLock.lock();
        try {
            final long untilMs = System.currentTimeMillis() + stopDeadlineMs;
            FutureTask<Boolean> stopping = null;
            while (stopping == null) {
                FutureTask<Boolean> blocker = null;
                publishLock.lock();
                try {
                    // Cancellation is recorded first and immediately. A start in progress is cancelled
                    // here (its commit is rejected); its native call is then waited for, not interrupted.
                    lifecycle.requestStop();
                    FutureTask<Boolean> s = inFlightStart;
                    FutureTask<Boolean> p = inFlightStop;
                    final String now = lifecycle.state().name();
                    if (s != null && !s.isDone()) {
                        blocker = s;
                    } else if (p != null && !p.isDone()) {
                        blocker = p;
                    } else if (pendingNative.get() == 0 && ("STOPPED".equals(now) || "FAILED".equals(now) || "IDLE".equals(now))) {
                        // Already verified stopped (or never started): no second native stop is issued.
                        lastDiagnostic = "";
                        return;
                    } else if (pendingNative.get() == 0) {
                        stopping = wrap(new NativeCall() {
                            @Override public boolean call() throws Exception {
                                manager.stopCore();
                                return manager.isV2rayCoreRunning();
                            }
                        });
                        inFlightStop = stopping;
                    }
                } finally {
                    publishLock.unlock();
                }
                if (stopping == null && !awaitIdle(blocker, untilMs)) {
                    lastDiagnostic = "Xray stop deadline exceeded: native call still pending; stop not verified";
                    lifecycle.stopTimedOut(lastDiagnostic);
                    backoff.recordFailure(clock.nowMs(), "stop deadline exceeded");
                    return;
                }
            }
            try {
                launch(stopping, "king-xray-stop");
            } catch (IllegalStateException launchFailure) {
                // The native stop never ran, so the runtime may still hold the TUN: UNCERTAIN, not STOPPED.
                Throwable cause = launchFailure.getCause() != null ? launchFailure.getCause() : launchFailure;
                lastDiagnostic = describe("could not start native stop worker; stop not verified", cause);
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop worker launch failed");
                return;
            }
            final boolean stillRunning;
            try {
                stillRunning = await(stopping, Math.max(1L, untilMs - System.currentTimeMillis()));
            } catch (TimeoutException timeout) {
                lastDiagnostic = "Xray stop deadline exceeded: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop deadline exceeded");
                return;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                lastDiagnostic = "Xray stop interrupted: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                return;
            } catch (CancellationException cancelled) {
                lastDiagnostic = "Xray stop cancelled before verification: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                return;
            } catch (Throwable failure) {
                lastDiagnostic = describe("Xray native stopCore failed", failure);
                lifecycle.stopTimedOut(lastDiagnostic);
                if (failure instanceof RuntimeException) throw (RuntimeException) failure;
                if (failure instanceof Error) throw (Error) failure;
                throw new IllegalStateException(lastDiagnostic, failure);
            }
            nativeEvidence.record(nativeEvidenceGeneration,
                    stillRunning ? KingXrayEvidenceLedger.State.RUNNING : KingXrayEvidenceLedger.State.STOPPED,
                    System.nanoTime(), "native stopCore followed by running-state query");
            if (stillRunning) {
                lastDiagnostic = "Xray stop not verified: native core still running";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop not verified");
                return;
            }
            if (!lifecycle.stopConfirmed()) {
                // Not in STOPPING (for example UNCERTAIN): clear it only with the evidence just read.
                lifecycle.confirmNativeStopped(false);
            }
            lastDiagnostic = "";
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            lastDiagnostic = "Xray stop interrupted while waiting: native stop not verified";
            lifecycle.stopTimedOut(lastDiagnostic);
        } finally {
            stopLock.unlock();
        }
    }
}
