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
    private final KingStartBackoff backoff = new KingStartBackoff();
    private final ReentrantLock startLock = new ReentrantLock();
    private final ReentrantLock stopLock = new ReentrantLock();
    private final ReentrantLock publishLock = new ReentrantLock();
    private final Object queryLock = new Object();
    private final AtomicInteger pendingNative = new AtomicInteger();
    /** Highest simultaneously admitted native-call count for this adapter instance. */
    private final AtomicInteger pendingNativePeak = new AtomicInteger();
    private final AtomicInteger workersStarted = new AtomicInteger();
    private final AtomicInteger workersLaunchAccepted = new AtomicInteger();
    private final java.util.concurrent.atomic.AtomicLong workerLaunchFailures = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong queryTimeouts = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong queryFailures = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong queryAdmissionRejections = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong coalescedStateQueries = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong startTimeouts = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong stopTimeouts = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeStartFailures = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeStopFailures = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong verifiedStops = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong startRequests = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong stopRequests = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong stateQueryRequests = new java.util.concurrent.atomic.AtomicLong();
    /** Completed caller-visible query observations, including callers sharing one native query. */
    private final java.util.concurrent.atomic.AtomicLong stateQueryRunningResults = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong stateQueryStoppedResults = new java.util.concurrent.atomic.AtomicLong();
    /** Number of native state-query tasks submitted to the worker executor. */
    private final java.util.concurrent.atomic.AtomicLong stateQueryNativeLaunchAttempts = new java.util.concurrent.atomic.AtomicLong();
    /** Number of native state-query tasks whose worker launch was accepted. */
    private final java.util.concurrent.atomic.AtomicLong stateQueryNativeLaunchAccepted = new java.util.concurrent.atomic.AtomicLong();
    /** Serializes public state-query outcome updates and their diagnostic snapshot capture. */
    private final Object queryMetricsLock = new Object();
    /** Serializes native-call telemetry publication and snapshot capture as one coherent sample. */
    private final Object nativeMetricsLock = new Object();
    private final java.util.concurrent.atomic.AtomicLong nativeCallCount = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeCallDurationTotalMs = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong diagnosticSnapshotSequence = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeCallDurationMaxMs = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeCallTrueResults = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeCallFalseResults = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong nativeCallExceptions = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong lastNativeCallDurationMs = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicReference<String> lastNativeCallOutcome =
            new java.util.concurrent.atomic.AtomicReference<>("NONE");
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
        this(service, listener, () -> System.nanoTime() / 1_000_000L,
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

    /** Number of native worker launch attempts made by this adapter (including rejected launches). */
    int workersStarted() { return workersStarted.get(); }

    /** Restart backoff failure count, for diagnostics and tests. */
    int restartFailures() { return backoff.failures(); }
    /** Whether this service instance currently owns the process-wide Xray listener binding. */
    boolean listenerBound() { return listenerBound; }

    /** Stable label for the captured native-operation flags; never reads live state. */
    static String nativeActivity(boolean startInFlight, boolean stopInFlight,
                                 boolean queryInFlight) {
        int active = (startInFlight ? 1 : 0) + (stopInFlight ? 1 : 0)
                + (queryInFlight ? 1 : 0);
        if (active == 0) return "IDLE";
        if (active > 1) return "MULTIPLE";
        if (startInFlight) return "START";
        if (stopInFlight) return "STOP";
        return "QUERY";
    }

    /** Adds non-negative duration samples without allowing aggregate overflow. */
    static long saturatedNonNegativeAdd(long current, long increment) {
        if (current < 0L || increment < 0L) {
            throw new IllegalArgumentException("duration values must be non-negative");
        }
        return Long.MAX_VALUE - current < increment ? Long.MAX_VALUE : current + increment;
    }

    private static void incrementSaturated(java.util.concurrent.atomic.AtomicLong counter) {
        counter.updateAndGet(value -> value == Long.MAX_VALUE ? value : value + 1L);
    }

    private static void incrementSaturated(AtomicInteger counter) {
        counter.updateAndGet(value -> value == Integer.MAX_VALUE ? value : value + 1);
    }

    private void incrementQueryMetric(java.util.concurrent.atomic.AtomicLong counter) {
        synchronized (queryMetricsLock) {
            incrementSaturated(counter);
        }
    }

    /** Immutable point-in-time adapter diagnostics; unknown state is never coerced to stopped. */
    java.util.Map<String, Object> runtimeSnapshot() {
        boolean startInFlight;
        boolean stopInFlight;
        boolean queryInFlight;
        // Match the native admission lock order (publishLock -> queryLock) so diagnostic
        // operation flags describe one coherent publication window without changing it.
        publishLock.lock();
        try {
            startInFlight = inFlightStart != null && !inFlightStart.isDone();
            stopInFlight = inFlightStop != null && !inFlightStop.isDone();
            synchronized (queryLock) {
                queryInFlight = inFlightQuery != null && !inFlightQuery.isDone();
            }
        } finally {
            publishLock.unlock();
        }
        // Capture each state machine exactly once. Reading the summary fields separately
        // could otherwise combine different lifecycle/backoff revisions in one snapshot.
        final long capturedAtMs = clock.nowMs();
        java.util.Map<String, Object> lifecycleSnapshot = lifecycle.diagnosticsSnapshot();
        java.util.Map<String, Object> backoffSnapshot = backoff.snapshot(capturedAtMs);
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        // A monotonic sequence lets telemetry consumers distinguish successive snapshots
        // even when the injected monotonic clock has coarse resolution.
        long snapshotSequence = diagnosticSnapshotSequence.updateAndGet(
                value -> value == Long.MAX_VALUE ? value : value + 1L);
        out.put("snapshotSequence", snapshotSequence);
        out.put("snapshotSchemaVersion", 1);
        // clock.nowMs() is the injected monotonic clock, not wall-clock epoch time.
        out.put("snapshotCapturedAtMonotonicMs", capturedAtMs);
        out.put("coreId", id());
        out.put("lifecycleState", lifecycleSnapshot.get("state"));
        out.put("lifecycleStateRevision", lifecycleSnapshot.get("stateRevision"));
        out.put("lifecycleTransitionCount", lifecycleSnapshot.get("transitionCount"));
        out.put("lifecycleLastIssuedAttempt", lifecycleSnapshot.get("lastIssuedAttempt"));
        // Flatten the most operationally useful lifecycle evidence for lightweight
        // telemetry consumers while retaining the complete nested snapshot contract.
        out.put("lifecycleAttemptId", lifecycleSnapshot.get("currentAttempt"));
        out.put("lifecycleLastReason", lifecycleSnapshot.get("lastReason"));
        out.put("lifecycleCanReleaseTun", lifecycleSnapshot.get("canReleaseTun"));
        out.put("lifecycleCanStart", lifecycleSnapshot.get("canStart"));
        out.put("lifecycleRequiresNativeVerification", lifecycleSnapshot.get("requiresNativeVerification"));
        out.put("lifecycleAttemptIdExhausted", lifecycleSnapshot.get("attemptIdExhausted"));
        out.put("lifecycleHasActiveAttempt", lifecycleSnapshot.get("hasActiveAttempt"));
        out.put("lifecycleIsTransitioning", lifecycleSnapshot.get("isTransitioning"));
        out.put("lifecycleIsTerminal", lifecycleSnapshot.get("isTerminal"));
        out.put("lifecycle", lifecycleSnapshot);
        out.put("listenerBound", listenerBound);
        out.put("nativeControllerInitialized", nativeControllerInitialized);
        int capturedPendingNativeOps = pendingNativeOps();
        int capturedNativeOperationsInFlight = (startInFlight ? 1 : 0)
                + (stopInFlight ? 1 : 0) + (queryInFlight ? 1 : 0);
        out.put("pendingNativeOps", capturedPendingNativeOps);
        out.put("pendingNativePeak", pendingNativePeak.get());
        out.put("nativeWorkPending", capturedPendingNativeOps > 0);
        out.put("nativeOperationsInFlight", capturedNativeOperationsInFlight);
        // A compact, derived label makes native activity readable without inferring it
        // from counters that may include completed or rejected operations.
        out.put("nativeActivity", nativeActivity(startInFlight, stopInFlight, queryInFlight));
        out.put("nativeStartInFlight", startInFlight);
        out.put("nativeStopInFlight", stopInFlight);
        out.put("nativeQueryInFlight", queryInFlight);
        out.put("startDeadlineMs", startDeadlineMs);
        out.put("stopDeadlineMs", stopDeadlineMs);
        out.put("queryDeadlineMs", queryDeadlineMs);
        out.put("workersStarted", workersStarted());
        out.put("workersLaunchAccepted", workersLaunchAccepted.get());
        out.put("workerLaunchFailures", workerLaunchFailures.get());
        out.put("restartFailures", backoffSnapshot.get("consecutiveFailures"));
        out.put("restartBackoff", backoffSnapshot);
        final long measuredQueryRequests;
        final long measuredQueryNativeLaunchAttempts;
        final long measuredQueryNativeLaunchAccepted;
        final long measuredQueryRunningResults;
        final long measuredQueryStoppedResults;
        final long measuredQueryTimeouts;
        final long measuredQueryFailures;
        final long measuredQueryAdmissionRejections;
        final long measuredCoalescedStateQueries;
        synchronized (queryMetricsLock) {
            measuredQueryRequests = stateQueryRequests.get();
            measuredQueryNativeLaunchAttempts = stateQueryNativeLaunchAttempts.get();
            measuredQueryNativeLaunchAccepted = stateQueryNativeLaunchAccepted.get();
            measuredQueryRunningResults = stateQueryRunningResults.get();
            measuredQueryStoppedResults = stateQueryStoppedResults.get();
            measuredQueryTimeouts = queryTimeouts.get();
            measuredQueryFailures = queryFailures.get();
            measuredQueryAdmissionRejections = queryAdmissionRejections.get();
            measuredCoalescedStateQueries = coalescedStateQueries.get();
        }
        out.put("queryTimeouts", measuredQueryTimeouts);
        out.put("queryFailures", measuredQueryFailures);
        out.put("queryAdmissionRejections", measuredQueryAdmissionRejections);
        out.put("coalescedStateQueries", measuredCoalescedStateQueries);
        out.put("startTimeouts", startTimeouts.get());
        out.put("stopTimeouts", stopTimeouts.get());
        out.put("nativeStartFailures", nativeStartFailures.get());
        out.put("nativeStopFailures", nativeStopFailures.get());
        out.put("verifiedStops", verifiedStops.get());
        out.put("startRequests", startRequests.get());
        out.put("stopRequests", stopRequests.get());
        out.put("stateQueryRequests", measuredQueryRequests);
        out.put("stateQueryNativeLaunchAttempts", measuredQueryNativeLaunchAttempts);
        out.put("stateQueryNativeLaunchAccepted", measuredQueryNativeLaunchAccepted);
        out.put("stateQueryRunningResults", measuredQueryRunningResults);
        out.put("stateQueryStoppedResults", measuredQueryStoppedResults);
        // Requests without a completed boolean observation remain explicitly unknown.
        long measuredQueryResults = saturatedNonNegativeAdd(
                measuredQueryRunningResults, measuredQueryStoppedResults);
        long measuredUnknownQueryResults = measuredQueryRequests > measuredQueryResults
                ? measuredQueryRequests - measuredQueryResults : 0L;
        out.put("stateQueryUnknownResults", measuredUnknownQueryResults);
        long measuredQueryOutcomeTotal = saturatedNonNegativeAdd(
                measuredQueryResults, measuredUnknownQueryResults);
        out.put("stateQueryOutcomeTotal", measuredQueryOutcomeTotal);
        out.put("stateQueryOutcomeTotalAtLimit", measuredQueryOutcomeTotal == Long.MAX_VALUE);
        out.put("stateQueryTimedOutResults", measuredQueryTimeouts);
        out.put("stateQueryFailedResults", measuredQueryFailures);
        out.put("stateQueryAdmissionRejectedResults", measuredQueryAdmissionRejections);
        long measuredClassifiedUnknown = saturatedNonNegativeAdd(
                saturatedNonNegativeAdd(measuredQueryTimeouts, measuredQueryFailures),
                measuredQueryAdmissionRejections);
        long measuredClassifiedTotal = saturatedNonNegativeAdd(
                measuredQueryResults, measuredClassifiedUnknown);
        out.put("stateQueryPendingResults", measuredQueryRequests > measuredClassifiedTotal
                ? measuredQueryRequests - measuredClassifiedTotal : 0L);
        // Read the aggregate inputs once so the published average is derived from the
        // exact same captured values exposed alongside it in this immutable snapshot.
        long measuredNativeCalls;
        long measuredNativeDurationMs;
        long measuredNativeDurationMaxMs;
        long measuredNativeTrueResults;
        long measuredNativeFalseResults;
        long measuredNativeExceptions;
        long measuredLastNativeCallDurationMs;
        String measuredLastNativeCallOutcome;
        synchronized (nativeMetricsLock) {
            measuredNativeCalls = nativeCallCount.get();
            measuredNativeDurationMs = nativeCallDurationTotalMs.get();
            measuredNativeDurationMaxMs = nativeCallDurationMaxMs.get();
            measuredNativeTrueResults = nativeCallTrueResults.get();
            measuredNativeFalseResults = nativeCallFalseResults.get();
            measuredNativeExceptions = nativeCallExceptions.get();
            measuredLastNativeCallDurationMs = lastNativeCallDurationMs.get();
            measuredLastNativeCallOutcome = lastNativeCallOutcome.get();
        }
        out.put("nativeCallCount", measuredNativeCalls);
        out.put("nativeCallDurationTotalMs", measuredNativeDurationMs);
        // Distinguish an aggregate pinned at the saturation ceiling for telemetry consumers.
        out.put("nativeCallDurationTotalAtLimit", measuredNativeDurationMs == Long.MAX_VALUE);
        out.put("nativeCallDurationMaxMs", measuredNativeDurationMaxMs);
        out.put("nativeCallDurationAverageMs", measuredNativeCalls == 0L
                ? 0L : measuredNativeDurationMs / measuredNativeCalls);
        out.put("nativeCallTrueResults", measuredNativeTrueResults);
        out.put("nativeCallFalseResults", measuredNativeFalseResults);
        out.put("nativeCallExceptions", measuredNativeExceptions);
        // Keep the failed and total outcome views derived from the same locked counters.
        long measuredNativeFailures = saturatedNonNegativeAdd(
                measuredNativeFalseResults, measuredNativeExceptions);
        long measuredNativeOutcomeTotal = saturatedNonNegativeAdd(
                measuredNativeTrueResults, measuredNativeFailures);
        out.put("nativeCallFailedResults", measuredNativeFailures);
        out.put("nativeCallOutcomeTotal", measuredNativeOutcomeTotal);
        out.put("nativeCallOutcomeTotalAtLimit", measuredNativeOutcomeTotal == Long.MAX_VALUE);
        out.put("lastNativeCallOutcome", measuredLastNativeCallOutcome);
        out.put("lastNativeCallDurationMs", measuredLastNativeCallDurationMs);
        out.put("diagnostic", diagnostic());
        return java.util.Collections.unmodifiableMap(out);
    }

    private static String describe(String prefix, Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.trim().isEmpty()) message = failure.getClass().getSimpleName();
        if (message.length() > 240) message = message.substring(0, 240);
        return prefix + ": " + message;
    }

    /** Acquires one pending-native slot without allowing integer overflow. */
    static boolean acquirePendingSlot(AtomicInteger pending) {
        if (pending == null) throw new IllegalArgumentException("pending counter is required");
        while (true) {
            int current = pending.get();
            if (current == Integer.MAX_VALUE) return false;
            if (pending.compareAndSet(current, current + 1)) return true;
        }
    }

    /** Acquires a pending slot and atomically records the exact admitted high-water value. */
    static boolean acquirePendingSlot(AtomicInteger pending, AtomicInteger peak) {
        if (pending == null || peak == null) throw new IllegalArgumentException("pending and peak counters are required");
        while (true) {
            int current = pending.get();
            if (current == Integer.MAX_VALUE) return false;
            int admitted = current + 1;
            if (pending.compareAndSet(current, admitted)) {
                peak.accumulateAndGet(admitted, Math::max);
                return true;
            }
        }
    }

    /** Releases one pending-native slot without allowing a negative count. */
    static boolean releasePendingSlot(AtomicInteger pending) {
        if (pending == null) throw new IllegalArgumentException("pending counter is required");
        while (true) {
            int current = pending.get();
            if (current <= 0) return false;
            if (pending.compareAndSet(current, current - 1)) return true;
        }
    }

    /** A single accounting token prevents a launch race from decrementing pending twice. */
    private final class NativeFutureTask extends FutureTask<Boolean> {
        private final java.util.concurrent.atomic.AtomicBoolean pendingReleased;

        NativeFutureTask(Callable<Boolean> call,
                         java.util.concurrent.atomic.AtomicBoolean pendingReleased) {
            super(call);
            this.pendingReleased = pendingReleased;
        }

        void releasePending() {
            if (pendingReleased.compareAndSet(false, true)) releasePendingSlot(pendingNative);
        }
    }

    /** Wraps a native call so pending accounting is released exactly once on every launch path. */
    private FutureTask<Boolean> wrap(final NativeCall call) {
        final java.util.concurrent.atomic.AtomicBoolean pendingReleased =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        return new NativeFutureTask(new Callable<Boolean>() {
            @Override public Boolean call() throws Exception {
                final long startedAtNanos = System.nanoTime();
                try {
                    final boolean result = call.call();
                    synchronized (nativeMetricsLock) {
                        incrementSaturated(result ? nativeCallTrueResults : nativeCallFalseResults);
                        lastNativeCallOutcome.set(result ? "TRUE" : "FALSE");
                    }
                    return result;
                } catch (Exception failure) {
                    synchronized (nativeMetricsLock) {
                        incrementSaturated(nativeCallExceptions);
                        lastNativeCallOutcome.set("EXCEPTION");
                    }
                    throw failure;
                } catch (Error failure) {
                    synchronized (nativeMetricsLock) {
                        incrementSaturated(nativeCallExceptions);
                        lastNativeCallOutcome.set("EXCEPTION");
                    }
                    throw failure;
                } finally {
                    final long elapsedNanos = Math.max(0L, System.nanoTime() - startedAtNanos);
                    final long elapsedMs = TimeUnit.NANOSECONDS.toMillis(elapsedNanos);
                    synchronized (nativeMetricsLock) {
                        lastNativeCallDurationMs.set(elapsedMs);
                        incrementSaturated(nativeCallCount);
                        nativeCallDurationTotalMs.updateAndGet(value ->
                                saturatedNonNegativeAdd(value, elapsedMs));
                        nativeCallDurationMaxMs.accumulateAndGet(elapsedMs, Math::max);
                    }
                    if (pendingReleased.compareAndSet(false, true)) releasePendingSlot(pendingNative);
                }
            }
        }, pendingReleased);
    }

    /** Starts a wrapped call on its own daemon worker. The pending count rises here. */
    private void launch(FutureTask<Boolean> task, String name) {
        if (!acquirePendingSlot(pendingNative, pendingNativePeak)) {
            // This task was published by its caller but will never receive a worker.
            // Mark it terminal before returning so shared-query admission can replace it
            // on the next request instead of coalescing forever onto an unstarted task.
            task.cancel(false);
            lastDiagnostic = "native operation rejected: pending counter exhausted";
            throw new IllegalStateException(lastDiagnostic);
        }
        try {
            Thread worker = new Thread(task, name);
            worker.setDaemon(true);
            incrementSaturated(workersStarted);
            workerStarter.start(worker);
            incrementSaturated(workersLaunchAccepted);
        } catch (Throwable startError) {
            incrementSaturated(workerLaunchFailures);
            if (task instanceof NativeFutureTask) {
                ((NativeFutureTask) task).releasePending();
            } else {
                releasePendingSlot(pendingNative);
            }
            task.cancel(false);
            lastDiagnostic = describe("could not start native worker", startError);
            throw new IllegalStateException(lastDiagnostic, startError);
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
        incrementQueryMetric(stateQueryRequests);
        FutureTask<Boolean> query;
        // Query admission shares the publication lock with start/stop. This closes the
        // check-then-launch race where a query could begin after stop had claimed the
        // native mutation slot, or stop could begin after a query passed its first check.
        publishLock.lock();
        try {
            if (mutatingPending()) {
                incrementQueryMetric(queryAdmissionRejections);
                lastDiagnostic = "Xray state unknown: native start or stop in flight";
                throw new IllegalStateException(lastDiagnostic);
            }
            synchronized (queryLock) {
                if (inFlightQuery == null || inFlightQuery.isDone()) {
                    inFlightQuery = wrap(new NativeCall() {
                        @Override public boolean call() { return manager.isV2rayCoreRunning(); }
                    });
                    incrementQueryMetric(stateQueryNativeLaunchAttempts);
                    launch(inFlightQuery, "king-xray-query");
                    incrementQueryMetric(stateQueryNativeLaunchAccepted);
                } else {
                    incrementQueryMetric(coalescedStateQueries);
                }
                query = inFlightQuery;
            }
        } finally {
            publishLock.unlock();
        }
        try {
            boolean running = await(query, queryDeadlineMs);
            // Count successful public observations, not just native invocations:
            // coalesced callers each receive an independently useful result.
            synchronized (queryMetricsLock) {
                incrementSaturated(running ? stateQueryRunningResults : stateQueryStoppedResults);
            }
            return running;
        } catch (TimeoutException timeout) {
            incrementQueryMetric(queryTimeouts);
            lastDiagnostic = "Xray running-state query deadline exceeded: state unknown";
            throw new IllegalStateException(lastDiagnostic, timeout);
        } catch (RuntimeException failure) {
            incrementQueryMetric(queryFailures);
            lastDiagnostic = describe("Xray running-state query failed", failure);
            throw failure;
        } catch (Error failure) {
            incrementSaturated(queryFailures);
            lastDiagnostic = describe("Xray running-state query failed", failure);
            throw failure;
        } catch (Exception failure) {
            incrementSaturated(queryFailures);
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
        incrementSaturated(startRequests);
        if (session == null || session.config == null || session.config.trim().isEmpty()) {
            lastDiagnostic = "Xray start refused: empty core session/config";
            return false;
        }
        String configIssue = KingXrayConfigPreflight.validate(session.config);
        if (!configIssue.isEmpty()) {
            lastDiagnostic = "Xray start refused before JNI: " + configIssue;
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
            final boolean transitioned = lifecycle.startFailed(attempt, true, reason);
            if (transitioned) backoff.recordFailure(clock.nowMs(), reason);
            lastDiagnostic = reason;
            return false;
        }
        try {
            final boolean started = await(task, startDeadlineMs);
            if (started) {
                if (lifecycle.startSucceeded(attempt)) {
                    backoff.recordSuccess();
                    lastDiagnostic = "";
                    return true;
                }
                // Stop cancelled this attempt while the native start ran. Stop owns the teardown.
                lastDiagnostic = "Xray start cancelled by stop; native teardown owned by stop";
                return false;
            }
            incrementSaturated(nativeStartFailures);
            return failedStart(attempt, "Xray native startCore returned false", true);
        } catch (TimeoutException timeout) {
            incrementSaturated(startTimeouts);
            // The native start may still complete. Its outcome is unknown: UNCERTAIN. The late
            // result is discarded; no caller waits for it and it cannot commit (attempt is stale).
            final boolean transitioned =
                    lifecycle.startFailed(attempt, false, "start deadline exceeded");
            if (transitioned) backoff.recordFailure(clock.nowMs(), "start deadline exceeded");
            lastDiagnostic = "Xray start deadline exceeded: native outcome unverified (UNCERTAIN)";
            return false;
        } catch (Throwable failure) {
            incrementSaturated(nativeStartFailures);
            return failedStart(attempt, describe("Xray native startCore failed", failure), true);
        }
    }

    /**
     * Records a failed start. The runtime is FAILED only when a fresh query confirms it stopped;
     * otherwise UNCERTAIN. A cancelled attempt changes nothing and is not a restart failure.
     */
    private boolean failedStart(long attempt, String reason, boolean queryAllowed) {
        boolean confirmedStopped = false;
        if (queryAllowed) {
            try {
                confirmedStopped = !isRunning();
            } catch (Throwable stateError) {
                confirmedStopped = false;
            }
        }
        // A concurrent stop may supersede this attempt while the verification query runs.
        // Count a restart failure only if this call actually commits the FAILED/UNCERTAIN transition.
        final boolean transitioned = lifecycle.startFailed(attempt, confirmedStopped, reason);
        if (transitioned) backoff.recordFailure(clock.nowMs(), reason);
        lastDiagnostic = reason;
        return false;
    }

    /**
     * Creates a wrap-safe nanoTime deadline. Java's monotonic clock is allowed to
     * wrap; keeping every duration below half the signed range makes subtraction
     * unambiguous even when the absolute deadline crosses Long.MAX_VALUE.
     */
    static long deadlineAfterMillis(long nowNanos, long durationMs) {
        if (durationMs <= 0L) return nowNanos;
        final long maximumSafeMs = TimeUnit.NANOSECONDS.toMillis(Long.MAX_VALUE / 2L);
        final long boundedMs = Math.min(durationMs, maximumSafeMs);
        return nowNanos + TimeUnit.MILLISECONDS.toNanos(boundedMs);
    }

    /** Remaining milliseconds from a monotonic nanoTime deadline; zero means expired. */
    static long remainingMs(long deadlineNanos, long nowNanos) {
        long remainingNanos = deadlineNanos - nowNanos;
        return remainingNanos <= 0L ? 0L
                : Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNanos));
    }

    private static long remainingMs(long deadlineNanos) {
        return remainingMs(deadlineNanos, System.nanoTime());
    }

    /** Polls until the blocker is done and no native call is pending, or until the deadline. */
    private boolean awaitIdle(FutureTask<Boolean> blocker, long untilNanos) throws InterruptedException {
        while ((blocker != null && !blocker.isDone()) || pendingNative.get() > 0) {
            long remainingNanos = untilNanos - System.nanoTime();
            if (remainingNanos <= 0L) return false;
            TimeUnit.NANOSECONDS.sleep(Math.min(
                    TimeUnit.MILLISECONDS.toNanos(5L), remainingNanos));
        }
        return true;
    }

    /** Waits against the original monotonic deadline without millisecond rounding. */
    private static boolean awaitUntil(FutureTask<Boolean> task, long deadlineNanos) throws Exception {
        long remainingNanos = deadlineNanos - System.nanoTime();
        if (remainingNanos <= 0L) throw new TimeoutException("native operation deadline elapsed");
        return task.get(remainingNanos, TimeUnit.NANOSECONDS);
    }

    @Override
    public void stop() {
        incrementSaturated(stopRequests);
        stopLock.lock();
        try {
            final long untilNanos = deadlineAfterMillis(System.nanoTime(), stopDeadlineMs);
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
                if (stopping == null && !awaitIdle(blocker, untilNanos)) {
                    incrementSaturated(stopTimeouts);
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
                incrementSaturated(nativeStopFailures);
                lastDiagnostic = describe("could not start native stop worker; stop not verified", cause);
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop worker launch failed");
                return;
            }
            final boolean stillRunning;
            try {
                stillRunning = awaitUntil(stopping, untilNanos);
            } catch (TimeoutException timeout) {
                incrementSaturated(stopTimeouts);
                lastDiagnostic = "Xray stop deadline exceeded: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop deadline exceeded");
                return;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                lastDiagnostic = "Xray stop interrupted: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop interrupted before verification");
                return;
            } catch (CancellationException cancelled) {
                lastDiagnostic = "Xray stop cancelled before verification: native stop not verified";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop cancelled before verification");
                return;
            } catch (Throwable failure) {
                incrementSaturated(nativeStopFailures);
                lastDiagnostic = describe("Xray native stopCore failed", failure);
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "native stop failed");
                if (failure instanceof RuntimeException) throw (RuntimeException) failure;
                if (failure instanceof Error) throw (Error) failure;
                throw new IllegalStateException(lastDiagnostic, failure);
            }
            if (stillRunning) {
                incrementSaturated(nativeStopFailures);
                lastDiagnostic = "Xray stop not verified: native core still running";
                lifecycle.stopTimedOut(lastDiagnostic);
                backoff.recordFailure(clock.nowMs(), "stop not verified");
                return;
            }
            if (!lifecycle.stopConfirmed()) {
                // Not in STOPPING (for example UNCERTAIN): clear it only with the evidence just read.
                lifecycle.confirmNativeStopped(false);
            }
            incrementSaturated(verifiedStops);
            lastDiagnostic = "";
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            lastDiagnostic = "Xray stop interrupted while waiting: native stop not verified";
            lifecycle.stopTimedOut(lastDiagnostic);
            backoff.recordFailure(clock.nowMs(), "stop interrupted while waiting");
        } finally {
            stopLock.unlock();
        }
    }
}
