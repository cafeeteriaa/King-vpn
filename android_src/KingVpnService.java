package com.kingvpn.king_vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.ConnectException;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Proxy;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;
import java.text.SimpleDateFormat;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import dev.amirzr.flutter_v2ray_client.v2ray.utils.V2rayConfig;

/**
 * KINGVPN: our own VPN service.
 *
 * The core (libv2ray) is used from the flutter_v2ray_client plugin, but the
 * VPN service lifecycle is owned by this class.
 *
 * KINGFAILOVER: this service keeps checking the health of the active server
 * even when the Flutter app itself is closed (same method v2rayNG uses: HTTP
 * 204 request from inside the tunnel). If the server dies, or the core fails
 * to come up, it switches to the next server from a backup list. The backup
 * list comes from Dart via the "backups" extra and is also stored in
 * SharedPreferences, so if Android restarts the service (START_STICKY) it
 * resumes where it left off.
 *
 * IMPROVEMENTS over previous version:
 *   • FIX: watchdog self-kill. When `starting` was true for longer than
 *     CHECK_EVERY_SEC (30 s), `checkOnce()` returned without rescheduling and
 *     the watchdog stopped permanently. Now it reschedules even while starting.
 *   • FIX: protect() every outbound socket of the core BEFORE startCore, so the
 *     VPN app's own traffic never loops back into the tunnel (route loop that
 *     makes apps show "connected" but with zero real throughput).
 *   • FIX: startForeground() on Android 14+ can throw SecurityException if the
 *     declared foregroundServiceType is not honored. We now retry without the
 *     typed builder on failure, so the service still starts.
 *   • FIX: stopCore() (via stopEverything) now has a timeout so a hung core
 *     cannot block shutdown.
 *   • FIX: bringUp() has a hard 20 s timeout; if a server is stuck starting,
 *     it is skipped instead of blocking the whole service.
 *   • ADD: lastError field exposed for Dart diagnostics.
 *   • ADD: notification text now reflects the real state instead of generic
 *     "connected" wording.
 */
public class KingVpnService extends VpnService implements V2rayServicesListener {

    private static final String TAG = "KingVpnService";
    public static final String ACTION_START = "com.kingvpn.king_vpn.VPN_START";
    public static final String ACTION_STOP = "com.kingvpn.king_vpn.VPN_STOP";
    public static final String EXTRA_CONFIG = "config";
    public static final String EXTRA_REMARK = "remark";
    public static final String EXTRA_ADDR = "addr";
    public static final String EXTRA_PORT = "port";
    /** JSON array: [{"config":"...","remark":"...","addr":"...","port":"..."}, ...] */
    public static final String EXTRA_BACKUPS = "backups";

    private static final int NOTIF_ID = 42;
    /** جدید: notification id used by the plugin (V2rayCoreManager.NOTIFICATION_ID). */
    private static final int PLUGIN_NOTIF_ID = 1;
    /** جدید: libv2ray is wired once per process; see wireCoreOnce(). */
    private static volatile boolean coreWired = false;
    private static final String CHANNEL_ID = "king_vpn";
    private static final int MTU = 1500;

    /** Same local HTTP port that the Dart side configures for the core (httpProxyPort). */
    private static final int LOCAL_HTTP_PORT = 10809;
    private static final int CHECK_EVERY_SEC = 30;
    private static final int CHECK_TIMEOUT_MS = 8000;
    /** Soft failures in a row before we switch servers. */
    private static final int FAILS_BEFORE_SWITCH = 2;
    private static final int MAX_BACKUPS = 8;
    /** Hard cap on a single bringUp() call; stuck servers are skipped. */
    private static final long BRING_UP_TIMEOUT_MS = 20_000L;

    /** BACKOFF: after the whole list failed, retry with growing delays (capped). */
    private static final int[] BACKOFF_SEC = {2, 4, 8, 16, 32, 60};

    private static final int SCORE_MIN = -20;
    private static final int SCORE_MAX = 20;
    private static final int SCORE_WIN_AFTER_CHECKS = 2;

    private static final String PREFS = "king_vpn_state";
    private static final String SCORE_PREFS = "king_vpn_scores";

    /** Boolean extra: the user chose national-network mode (international internet cut). */
    public static final String EXTRA_NATIONAL = "national";
    /** Attempt id from Dart (see own_vpn.dart). 0 = no attempt (service restart / resume). */
    public static final String EXTRA_ATTEMPT = "attempt";
    /**
     * Probes used in national mode (international internet cut). Only domestic
     * destinations count there; the international probes always fail in that mode.
     */
    private static final String[] DOMESTIC_PROBE_URLS = {
            "https://www.aparat.com/",
            "https://www.digikala.com/",
            "https://www.snapp.ir/",
    };
    /**
     * Probes used in global mode. Only international destinations count there, so a
     * domestic site answering through a dead tunnel cannot mark the server as healthy.
     */
    private static final String[] INTERNATIONAL_PROBE_URLS = {
            "https://www.google.com/generate_204",
            "https://www.gstatic.com/generate_204",
    };

    private final Object lock = new Object();
    private final List<Srv> servers = new ArrayList<>();
    private ParcelFileDescriptor tun = null;
    /** Last successful Builder route configuration; configuration is not leak verification. */
    private volatile boolean ipv4DefaultRouteConfigured = false;
    private volatile boolean ipv6SinkholeRouteConfigured = false;
    private volatile int configuredDnsServerCount = 0;
    // جدید: ONE scheduler for the whole service (was a new executor per tick, never closed)
    private volatile ScheduledExecutorService scheduler = null;
    // جدید: the pending watchdog tick; cancelled when replaced
    private volatile ScheduledFuture<?> watchdogTask = null;
    /** Attempt id of the start that is currently active; sent with every status message. */
    private volatile long activeAttemptId = 0L;
    /** Attempt whose stop/revoke is being finalized; prevents stale stop events matching a newer start. */
    private volatile long stoppedAttemptId = -1L;
    private int currentIdx = 0;
    private int fails = 0;
    private int listExhaustedStreak = 0;
    private int healthyStreak = 0;
    private volatile boolean active = false;
    private volatile boolean stopping = false;
    private volatile boolean retryWaiting = false;
    // ---- Core ownership -------------------------------------------------------
    // The V2Ray core is ONE native instance and the TUN is ONE fd. Lock order is
    // lock -> coreLock -> tunLock. Every operation that starts or stops the core,
    // or opens or closes the TUN, runs under coreLock and only while its attempt
    // is still the newest (isCurrent). So an orphaned attempt can never touch the
    // core once it has been superseded, however long it lives: it either never
    // gets the lock and bails out, or it cleans up its own result before releasing.
    private final ReentrantLock coreLock = new ReentrantLock();
    /** Every new attempt, every stop and every timeout increments this. */
    private final AtomicInteger attemptSeq = new AtomicInteger(0);
    /** bringUp calls that have not returned yet, orphans included. */
    private final AtomicInteger inFlight = new AtomicInteger(0);
    /** True while a stopCore call is still running on its thread (it may hang). Core is fenced. */
    private volatile boolean coreStopping = false;
    /** Close the TUN only after a timed-out native stop has actually returned. */
    private boolean closeTunAfterCoreStop = false;
    /**
     * A native call (startCore/stopCore) that does not return cannot be killed from Java.
     * If one stays busy longer than HUNG_NATIVE_MS, the only real recovery is a fresh
     * process: the Go runtime behind the core cannot be reset in place. We save the
     * state first, then end the process; START_STICKY makes Android restart the service,
     * and resumeSaved() reconnects from the saved list.
     */
    private static final long HUNG_NATIVE_MS = 45_000L;
    private final AtomicLong nativeToken = new AtomicLong(0);
    private volatile boolean nativeBusy = false;
    private final AtomicBoolean recovering = new AtomicBoolean(false);
    /** True when the user asked to stop. A restart after a hang must not resume the connection. */
    private volatile boolean userStopped = false;
    /** How long a stop waits for coreLock before it leaves the core to the attempt holding it. */
    private static final long STOP_LOCK_WAIT_MS = 3000L;
    /** How long one stopCore call may take before the core is considered fenced. */
    private static final long STOP_CORE_WAIT_MS = 3000L;
    /** Guards the TUN handle only. Never acquire `lock` while holding this. */
    private final Object tunLock = new Object();
    /** Single worker: all start/stop/resume work runs here, never on the main thread. */
    private volatile ExecutorService worker = null;
    /** Serializes worker submission with onDestroy() detaching and shutting it down. */
    private final Object workerLock = new Object();

    /** Persisted national-mode flag (see EXTRA_NATIONAL). */
    private volatile boolean nationalMode = false;

    /** Last error message for Dart diagnostics (populated on failures). */
    private volatile String lastError = "";

    /** Diagnostic accessor for the last failure message. */
    public String getLastError() { return lastError; }

    /** جدید: receives start/stop outcomes; MainActivity forwards them to Dart. */
    public interface StatusSink {
        void onStatus(String state, String error, long attempt);
    }
    /** جدید: set by MainActivity. States: CONNECTED, FAILED, STOPPED. */
    public static volatile StatusSink statusSink = null;
    /** Optional telemetry sink; evidence is observational and is never treated as authenticated. */
    public interface EvidenceSink { void onEvidence(Map<String, Object> evidence); }
    public static volatile EvidenceSink evidenceSink = null;
    private final AtomicLong runtimeGeneration = new AtomicLong(0L);
    private final AtomicLong runtimeFailoverEvents = new AtomicLong(0L);
    private final AtomicLong healthProbeSamples = new AtomicLong(0L);
    private final AtomicLong healthProbeSuccesses = new AtomicLong(0L);
    private final AtomicLong healthProbeFailures = new AtomicLong(0L);
    /** Serializes probe counter updates with evidence snapshots to prevent torn totals. */
    private final Object healthProbeSnapshotLock = new Object();
    private volatile String lastHealthProbeResult = "not_observed";
    /** Cumulative Xray outbound counters delivered by flutter_v2ray_client's own core stats broadcast. */
    private final AtomicLong xrayUploadTotalBytes = new AtomicLong(-1L);
    private final AtomicLong xrayDownloadTotalBytes = new AtomicLong(-1L);
    private final AtomicLong xrayTxBytesDelta = new AtomicLong(0L);
    private final AtomicLong xrayRxBytesDelta = new AtomicLong(0L);
    private final AtomicLong xrayTrafficSamples = new AtomicLong(0L);
    /** Keeps totals, deltas and sample count from being observed as a torn snapshot. */
    private final Object xrayTrafficSnapshotLock = new Object();
    private volatile boolean xrayTrafficReceiverRegistered = false;
    private final BroadcastReceiver xrayTrafficReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            recordXrayCoreTraffic(intent);
        }
    };
    private volatile long lastEvidenceGeneration = 0L;
    /** جدید: the running instance, so the app can stop it directly (no background startService). */
    public static volatile KingVpnService instance = null;

    /** Emits service-owned lifecycle observations only; no byte counters or leak verdicts are fabricated. */
    private void emitRuntimeEvidence(String state, String event) {
        EvidenceSink sink = evidenceSink;
        if (sink == null) return;
        try {
            Map<String, Object> e = new HashMap<>();
            e.put("sessionId", getPackageName() + ":" + android.os.Process.myPid() + ":" + activeAttemptId);
            SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            e.put("observedAt", fmt.format(new java.util.Date()));
            e.put("source", "king_vpn_service");
            e.put("evidenceId", UUID.randomUUID().toString());
            e.put("event", event);
            Map<String, Object> tunnel = new HashMap<>();
            tunnel.put("state", state);
            boolean tunDescriptorOpen = false;
            synchronized (tunLock) {
                try {
                    tunDescriptorOpen = tun != null && tun.getFd() >= 0;
                } catch (IllegalStateException closedDescriptor) {
                    tunDescriptorOpen = false;
                }
            }
            boolean coreRunning = false;
            try {
                coreRunning = V2rayCoreManager.getInstance().isV2rayCoreRunning();
            } catch (Throwable stateError) {
                Log.w(TAG, "Unable to snapshot native core state for evidence", stateError);
            }
            tunnel.put("interfaceDescriptorOpen", tunDescriptorOpen);
            tunnel.put("coreRunning", coreRunning);
            tunnel.put("ipv4DefaultRouteConfigured", ipv4DefaultRouteConfigured);
            tunnel.put("ipv6SinkholeRouteConfigured", ipv6SinkholeRouteConfigured);
            tunnel.put("configuredDnsServerCount", configuredDnsServerCount);
            tunnel.put("routePolicyScope",
                    "VpnService.Builder route configuration and descriptor state only; no DNS, route, or IPv6 leak verdict.");
            e.put("tunnel", tunnel);
            synchronized (healthProbeSnapshotLock) {
                Map<String, Object> probe = new HashMap<>();
                probe.put("samples", healthProbeSamples.get());
                probe.put("successes", healthProbeSuccesses.get());
                probe.put("failures", healthProbeFailures.get());
                probe.put("lastResult", lastHealthProbeResult);
                e.put("healthProbe", probe);
            }
            synchronized (xrayTrafficSnapshotLock) {
                Map<String, Object> coreTraffic = new HashMap<>();
                coreTraffic.put("sampleCount", xrayTrafficSamples.get());
                coreTraffic.put("totalUploadBytes", Math.max(0L, xrayUploadTotalBytes.get()));
                coreTraffic.put("totalDownloadBytes", Math.max(0L, xrayDownloadTotalBytes.get()));
                coreTraffic.put("txBytesDelta", xrayTxBytesDelta.get());
                coreTraffic.put("rxBytesDelta", xrayRxBytesDelta.get());
                coreTraffic.put("source", "libv2ray_queryAllOutboundTrafficStats");
                coreTraffic.put("scope", "Xray proxy/block outbound counters; not a raw TUN descriptor byte counter");
                coreTraffic.put("tunnelByteAccounting", false);
                coreTraffic.put("authenticated", false);
                e.put("coreTraffic", coreTraffic);
            }
            Map<String, Object> recovery = new HashMap<>();
            long totalFailovers = runtimeFailoverEvents.get();
            long generation = runtimeGeneration.get();
            // Count a failover only when this recovery event actually changed
            // the selected server. A resume/reconnect on the same server is
            // recovery, but it is not a failover.
            boolean recoveryAttempted = event.startsWith("recovery_");
            boolean recoverySucceeded = recoveryAttempted && "connected".equals(state);
            boolean failoverOccurred = "recovery_failover_connected".equals(event);
            recovery.put("attempted", recoveryAttempted);
            recovery.put("recovered", recoverySucceeded);
            recovery.put("previousGeneration", recoveryAttempted
                    ? Math.max(0L, generation - 1L) : generation);
            recovery.put("activeGeneration", generation);
            recovery.put("failoverEvents", failoverOccurred ? 1L : 0L);
            recovery.put("totalFailoverEvents", totalFailovers);
            e.put("recovery", recovery);
            // tx/rx byte deltas and privacy checks are intentionally omitted until independently measured.
            Map<String, Object> signedEvidence = KingRuntimeEvidenceAuthenticator.sign(this, e);
            sink.onEvidence(signedEvidence);
        } catch (Throwable t) { Log.w(TAG, "evidence sink failed", t); }
    }

    /** جدید: sends a status to Dart if a sink is registered. Never throws. */
    private void emit(String state, String error, long attempt) {
        StatusSink s = statusSink;
        if (s == null) return;
        try {
            s.onStatus(state, error == null ? "" : error, attempt);
        } catch (Throwable t) {
            Log.w(TAG, "status sink failed", t);
        }
    }

    /** جدید: stop requested by the app while it is in the background. */
    public void stopFromApp() {
        requestStop();
        submit(this::stopEverything);
    }

    private static class Srv {
        final String config, remark, addr, port;

        Srv(String config, String remark, String addr, String port) {
            this.config = config;
            this.remark = remark;
            this.addr = addr;
            this.port = port;
        }

        String scoreKey() {
            return addr + ":" + port;
        }
    }

    private enum ProbeResult { OK, SOFT_FAIL, HARD_FAIL }

    /** Consume the plugin's package-scoped broadcast of libv2ray outbound counters. */
    private void registerXrayTrafficReceiver() {
        if (xrayTrafficReceiverRegistered) return;
        try {
            IntentFilter filter = new IntentFilter(getPackageName() + ".V2RAY_CONNECTION_INFO");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(xrayTrafficReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(xrayTrafficReceiver, filter);
            }
            xrayTrafficReceiverRegistered = true;
        } catch (Throwable t) {
            Log.w(TAG, "Unable to register Xray core traffic receiver", t);
        }
    }

    private void recordXrayCoreTraffic(Intent intent) {
        if (intent == null) return;
        long upload = intent.getLongExtra("UPLOAD_TRAFFIC", -1L);
        long download = intent.getLongExtra("DOWNLOAD_TRAFFIC", -1L);
        if (upload < 0L || download < 0L) return;

        synchronized (xrayTrafficSnapshotLock) {
            long previousUpload = xrayUploadTotalBytes.getAndSet(upload);
            long previousDownload = xrayDownloadTotalBytes.getAndSet(download);
            // The plugin resets totals when its controller is initialized. A reset
            // establishes a new baseline; it is never interpreted as a negative delta.
            long txDelta = previousUpload < 0L || upload < previousUpload
                    ? 0L : upload - previousUpload;
            long rxDelta = previousDownload < 0L || download < previousDownload
                    ? 0L : download - previousDownload;
            xrayTxBytesDelta.set(txDelta);
            xrayRxBytesDelta.set(rxDelta);
            xrayTrafficSamples.incrementAndGet();
        }
        emitRuntimeEvidence(active ? "connected" : "degraded", "xray_core_traffic_sample");
    }

    @Override
    public void onCreate() {
        super.onCreate();
        worker = Executors.newSingleThreadExecutor();
        instance = this; // جدید
        registerXrayTrafficReceiver();
        wireCoreOnce(); // جدید: was setUpListener() on every start
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // Keep this method short: it runs on the main thread, and the system
        // expects a foreground service to be promoted within a few seconds.
        if (intent == null) {
            // Android restarted the service (START_STICKY): promote immediately on the
            // main thread before queuing recovery, otherwise a busy worker can miss the
            // foreground-service deadline and Android may terminate the VPN process.
            if (!startForegroundSafe("در حال بازیابی اتصال…")) {
                lastError = "Unable to enter foreground mode during VPN service recovery";
                Log.e(TAG, lastError);
                requestStop();
                submit(this::stopEverything);
                return START_NOT_STICKY;
            }
            // No Dart start waiter belongs to a sticky restart.
            activeAttemptId = 0;
            stoppedAttemptId = -1;
            submit(this::resumeSaved);
            return START_STICKY;
        }
        String action = intent.getAction();
        if (ACTION_STOP.equals(action)) {
            // ACTION_STOP may itself arrive through startForegroundService; satisfy the
            // same deadline before asynchronous shutdown work is queued.
            startForegroundSafe("در حال قطع اتصال…");
            requestStop();
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            return START_NOT_STICKY;
        }

        String json = intent.getStringExtra(EXTRA_CONFIG);
        if (json == null || json.isEmpty()) {
            Log.e(TAG, "start without config");
            lastError = "start called with empty config";
            // جدید: startForegroundService requires startForeground() within 5 s, or Android
            // kills the process with ForegroundServiceDidNotStartInTimeException.
            updateNotification("خطا: تنظیمات سرور خالی است");
            requestStop();
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }

        Srv first = new Srv(
                json,
                orEmpty(intent.getStringExtra(EXTRA_REMARK)),
                orEmpty(intent.getStringExtra(EXTRA_ADDR)),
                orEmpty(intent.getStringExtra(EXTRA_PORT)));
        List<Srv> backups = parseBackups(intent.getStringExtra(EXTRA_BACKUPS));
        sortByScoreDesc(backups);
        nationalMode = intent.getBooleanExtra(EXTRA_NATIONAL, false);
        activeAttemptId = intent.getLongExtra(EXTRA_ATTEMPT, 0L);
        userStopped = false;

        if (!startForegroundSafe(first.remark)) {
            lastError = "Unable to enter foreground mode; VPN startup was refused";
            Log.e(TAG, lastError);
            emit("FAILED", lastError, activeAttemptId);
            requestStop();
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        final long attempt = activeAttemptId; // شناسه‌ی ۶۴ بیتی همین شروع
        submit(() -> startFlow(first, backups, attempt));
        return START_STICKY;
    }

    /** Runs a task on the single worker thread (never on the main thread). */
    private void submit(Runnable r) {
        synchronized (workerLock) {
            ExecutorService ex = worker;
            if (ex == null || ex.isShutdown()) {
                // onDestroy() owns the one final cleanup task. Never run a start/resume
                // task on an ad-hoc thread after the serialized worker has been detached.
                Log.w(TAG, "worker unavailable; dropping task after shutdown");
                return;
            }
            try {
                ex.execute(r);
            } catch (java.util.concurrent.RejectedExecutionException e) {
                // Shutdown cleanup is scheduled explicitly by onDestroy(); running this
                // arbitrary task concurrently could restart the VPN after destruction.
                Log.w(TAG, "worker rejected task; service shutdown owns cleanup", e);
            }
        }
    }

    /** Last-resort daemon execution when the service worker is already unavailable. */
    private void runFallback(Runnable r) {        Thread t = new Thread(r, "KingVpnService-fallback");
        t.setDaemon(true);
        t.start();
    }

    /** Worker side of ACTION_START: builds the list and connects. */    private void startFlow(Srv first, List<Srv> backups, long attempt) {
        synchronized (lock) {
            if (stopping) return; // a stop request arrived first
            // جدید: without the user's VPN consent, establish() fails for every server one by one.
            // Check once here and report a single clear error instead.
            if (VpnService.prepare(this) != null) {
                lastError = "VPN permission not granted";
                Log.e(TAG, lastError);
                emit("FAILED", lastError, attempt); // جدید
                stopEverything();
                return;
            }
            stopWatchdog();
            listExhaustedStreak = 0;
            healthyStreak = 0;
            servers.clear();
            servers.add(first);
            for (Srv b : backups) {
                if (servers.size() > MAX_BACKUPS) break;
                if (!b.config.equals(first.config)) servers.add(b);
            }
            currentIdx = 0; // جدید: new list starts at 0; a stale index from the last session was saved before
            fails = 0;      // جدید
            saveState(); // persist the pending list first, so a restart mid-connect can resume it
            if (connectFrom(0, false)) {
                saveState();
                startWatchdog(CHECK_EVERY_SEC);
                emit("CONNECTED", "", attempt); // جدید
            } else {
                lastError = "no server could be started";
                Log.e(TAG, lastError);
                emit("FAILED", lastError, attempt); // جدید
                stopEverything();
            }
        }
    }

    private void resumeSaved() {
        synchronized (lock) {
            if (stopping) return;
            if (!loadState()) {
                stopSelf();
                return;
            }
            startForegroundSafe(servers.get(currentIdx).remark);
            if (connectFrom(currentIdx, true)) {
                saveState();
                startWatchdog(CHECK_EVERY_SEC);
                return;
            }
            stopEverything();
        }
    }

    /**
     * Non-blocking half of a stop. Safe to call on the main thread: it only sets
     * flags and cancels the running attempt. The real work runs on the worker.
     */
    private void requestStop() {
        // Snapshot the owner before a later ACTION_START can replace activeAttemptId.
        // The matching STOPPED event then releases only that start's Dart waiter.
        stoppedAttemptId = activeAttemptId;
        userStopped = true;
        stopping = true;
        active = false;
        retryWaiting = false;
        // Supersede whatever attempt is running. It can no longer act on the core.
        attemptSeq.incrementAndGet();
    }

    /** Try each server starting at [first]; the first one that comes up wins. */
    private boolean connectFrom(int first, boolean recoveryAttempt) {
        int n = servers.size();
        final int previousIndex = currentIdx;
        for (int k = 0; k < n; k++) {
            if (stopping) return false; // جدید: a Stop stops the list walk at once; no next server starts
            int idx = (first + k) % n;
            Srv s = servers.get(idx);
            Log.i(TAG, "starting server " + idx + "/" + n + " " + s.remark);
            if (bringUpWithTimeout(s)) {
                boolean failoverOccurred = recoveryAttempt && idx != previousIndex;
                currentIdx = idx;
                long generation = runtimeGeneration.incrementAndGet();
                if (failoverOccurred) runtimeFailoverEvents.incrementAndGet();
                lastEvidenceGeneration = generation;
                emitRuntimeEvidence("connected", !recoveryAttempt
                        ? "initial_connected"
                        : failoverOccurred
                            ? "recovery_failover_connected"
                            : "recovery_connected");
                fails = 0;
                healthyStreak = 0;
                active = true;
                startForegroundSafe(s.remark);
                cancelPluginNotification(); // جدید
                return true;
            }
            Log.w(TAG, "server failed to start: " + s.remark);
        }
        return false;
    }

    /**
     * Runs bringUp() on its own thread with a hard timeout. A timed-out attempt is
     * superseded at once (attemptSeq is bumped), so it can never act on the core
     * afterwards. There is no join-and-continue: the next attempt does not start
     * the core until it holds coreLock, which the orphan releases only when it is done.
     */
    private boolean bringUpWithTimeout(Srv s) {
        final int myAttempt = attemptSeq.incrementAndGet();
        final boolean[] result = {false};
        final Object waitLock = new Object();
        final boolean[] done = {false};

        Thread attemptThread = new Thread(() -> {
            boolean ok = false;
            try {
                ok = bringUp(s, myAttempt);
            } catch (Throwable t) {
                Log.e(TAG, "bringUp threw", t);
                lastError = "bringUp: " + t.getMessage();
            } finally {
                synchronized (waitLock) {
                    result[0] = ok;
                    done[0] = true;
                    waitLock.notifyAll();
                }
            }
        });
        attemptThread.setDaemon(true);
        attemptThread.start();

        synchronized (waitLock) {
            long deadline = System.currentTimeMillis() + BRING_UP_TIMEOUT_MS;
            while (!done[0]) {
                if (stopping) break; // جدید: a Stop cancels this wait at once instead of up to 20 s
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) break;
                try {
                    waitLock.wait(Math.min(remaining, 100L)); // جدید: short slices so Stop is seen quickly
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            if (done[0]) return result[0];
        }
        // Not finished: either a Stop arrived or the timeout expired. Supersede this attempt
        // BEFORE reporting, so that if it returns later from startCore it sees it is stale.
        attemptSeq.incrementAndGet();
        if (stopping) {
            lastError = "stopped by user"; // جدید
            Log.i(TAG, lastError + " for " + s.remark);
        } else {
            lastError = "bringUp timed out after " + (BRING_UP_TIMEOUT_MS / 1000) + "s";
            Log.e(TAG, lastError + " for " + s.remark);
        }
        return false;
    }

    private static void closeQuietly(ParcelFileDescriptor fd) {
        if (fd == null) return;
        try { fd.close(); } catch (Exception ignored) {}
    }

    /** True only for the newest attempt, while no stop is in progress. */
    private boolean isCurrent(int myAttempt) {
        return myAttempt == attemptSeq.get() && !stopping;
    }

    /** True while any bringUp thread (including an orphan) is still inside the core path. */
    private boolean isStarting() {
        return inFlight.get() > 0;
    }

    /** Marks a native call as in progress and arms a watcher for it. */
    private void beginNative(final String what) {
        final long token = nativeToken.incrementAndGet();
        nativeBusy = true;
        Thread w = new Thread(() -> {
            try {
                Thread.sleep(HUNG_NATIVE_MS);
            } catch (InterruptedException ie) {
                return;
            }
            if (nativeBusy && nativeToken.get() == token) recoverWedgedCore(what);
        }, "king-native-watch");
        w.setDaemon(true);
        w.start();
    }

    private void endNative() {
        nativeBusy = false;
    }

    /**
     * The core is wedged inside a native call. Save what we need, then end the process so
     * Android restarts the service fresh (START_STICKY). If the user asked to stop, the
     * saved state is cleared so the restart does not reconnect.
     */
    private void recoverWedgedCore(String what) {
        if (!recovering.compareAndSet(false, true)) return;
        Log.e(TAG, what + " has not returned after " + (HUNG_NATIVE_MS / 1000)
                + "s; restarting the VPN process");
        try {
            if (userStopped) clearState();
            else saveState();
        } catch (Throwable t) {
            Log.w(TAG, "state save before restart failed", t);
        }
        android.os.Process.killProcess(android.os.Process.myPid());
    }

    /**
     * Stops the core if it is running. Caller must hold coreLock. The stop runs on its
     * own thread so that a hung native call cannot block shutdown forever. If it is
     * still running after STOP_CORE_WAIT_MS the core stays fenced (coreStopping) until
     * that call returns, and no start is allowed in the meantime.
     */
    private boolean stopCoreNow() {
        V2rayCoreManager core = V2rayCoreManager.getInstance();
        synchronized (tunLock) {
            if (coreStopping) {
                closeTunAfterCoreStop = true;
                return false;
            }
            final boolean running;
            try {
                running = core.isV2rayCoreRunning();
            } catch (Throwable stateError) {
                closeTunAfterCoreStop = true;
                lastError = "could not read core state before stop";
                Log.e(TAG, lastError + "; retaining TUN", stateError);
                return false;
            }
            if (!running) {
                if (closeTunAfterCoreStop) {
                    closeQuietly(tun);
                    tun = null;
                    closeTunAfterCoreStop = false;
                }
                return true;
            }
            coreStopping = true;
        }
        Thread t = new Thread(() -> {
            try {
                core.stopCore();
            } catch (Throwable ex) {
                Log.e(TAG, "stopCore failed", ex);
            } finally {
                endNative();
                final boolean stillRunning;
                try {
                    stillRunning = core.isV2rayCoreRunning();
                } catch (Throwable checkError) {
                    Log.e(TAG, "could not verify native core stop; retaining TUN", checkError);
                    synchronized (tunLock) {
                        coreStopping = false;
                        closeTunAfterCoreStop = true;
                    }
                    return;
                }
                synchronized (tunLock) {
                    coreStopping = false;
                    if (!stillRunning && closeTunAfterCoreStop) {
                        closeQuietly(tun);
                        tun = null;
                        closeTunAfterCoreStop = false;
                    } else if (stillRunning) {
                        // stopCore() may throw or return while the native process is alive.
                        // Keep both the descriptor and the deferred-close marker for retry.
                        closeTunAfterCoreStop = true;
                        Log.e(TAG, "native core remains running; retaining TUN until a verified stop");
                    }
                }
            }
        }, "KingVpnCoreStop");
        t.setDaemon(true);
        beginNative("stopCore");
        t.start();
        try {
            t.join(STOP_CORE_WAIT_MS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
        synchronized (tunLock) {
            if (coreStopping) {
                // The native core may still be using its TUN descriptor. Defer closing it
                // to the stop thread instead of tearing the interface out from underneath it.
                closeTunAfterCoreStop = true;
                Log.w(TAG, "stopCore still running; TUN close deferred until native stop returns");
                return false;
            }
            final boolean stillRunning;
            try {
                stillRunning = core.isV2rayCoreRunning();
            } catch (Throwable stateError) {
                closeTunAfterCoreStop = true;
                lastError = "could not verify native core stop";
                Log.e(TAG, lastError + "; retaining TUN", stateError);
                return false;
            }
            if (stillRunning) {
                closeTunAfterCoreStop = true;
                Log.e(TAG, "native core is still running after stop; TUN retained");
                return false;
            }
            if (closeTunAfterCoreStop) {
                closeQuietly(tun);
                tun = null;
                closeTunAfterCoreStop = false;
            }
            return true;
        }
    }

    /**
     * Worker-side start of one attempt. Everything that touches the shared core or the
     * TUN happens here, under coreLock, and only while this attempt is current.
     */
    private boolean bringUp(Srv s, int myAttempt) {
        inFlight.incrementAndGet();
        coreLock.lock();
        try {
            // A newer attempt, a stop, or a timeout may have superseded us while we waited.
            if (!isCurrent(myAttempt)) return false;

            V2rayConfig cfg = new V2rayConfig();
            cfg.V2RAY_FULL_JSON_CONFIG = s.config;
            cfg.REMARK = s.remark;
            cfg.CONNECTED_V2RAY_SERVER_ADDRESS = s.addr;
            cfg.CONNECTED_V2RAY_SERVER_PORT = s.port;
            cfg.APPLICATION_NAME = "King VPN";
            cfg.NOTIFICATION_DISCONNECT_BUTTON_NAME = "قطع";
            cfg.ENABLE_TRAFFIC_STATICS = true;

            V2rayCoreManager core = V2rayCoreManager.getInstance();
            // جدید: setUpListener() here rebuilt the CoreController, so the running core was
            // orphaned (isV2rayCoreRunning() read false on the new one, ports stayed bound).
            // Only the listener reference is updated now; the controller is never replaced.
            core.v2rayServicesListener = this;
            if (core.isV2rayCoreRunning()) {
                stopCoreNow();
                // Poll briefly until the core reports stopped (its flag may lag the call).
                long until = System.currentTimeMillis() + 1500L;
                while (core.isV2rayCoreRunning() && !coreStopping
                        && System.currentTimeMillis() < until) {
                    try { Thread.sleep(50); } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            // Refuse to start on a core that is still shutting down or still running.
            if (coreStopping || core.isV2rayCoreRunning()) {
                lastError = "core still busy from a previous attempt";
                Log.e(TAG, lastError);
                return false;
            }

            closeTun();
            ParcelFileDescriptor fd = establish(cfg);
            if (fd == null) {
                lastError = "VPN interface not established (permission missing?)";
                Log.e(TAG, lastError);
                return false;
            }
            synchronized (tunLock) {
                if (!isCurrent(myAttempt)) {
                    closeQuietly(fd);
                    return false;
                }
                tun = fd;
            }

            // SOCKETPROTECT: the service's own sockets must bypass the tunnel.
            try {
                protect((int) fd.getFd());
            } catch (Throwable t) {
                // Non-fatal; the core will still call onProtect() per socket
                Log.w(TAG, "protect(tun fd) failed", t);
            }

            boolean ok;
            try {
                beginNative("startCore");
                ok = core.startCore(cfg, fd.getFd());
            } catch (Throwable t) {
                Log.e(TAG, "startCore threw", t);
                lastError = "startCore: " + t.getMessage();
                ok = false;
            } finally {
                endNative();
            }
            if (!isCurrent(myAttempt)) {
                // Superseded while startCore ran. We still hold coreLock, so no other
                // attempt has touched the core; undo our own start and leave.
                boolean stopped = stopCoreNow();
                if (stopped) closeTun();
                return false;            }
            if (!ok) {
                lastError = "core startCore returned false";
                boolean stopped = stopCoreNow();
                if (stopped) closeTun();            }
            return ok;
        } finally {
            coreLock.unlock();
            inFlight.decrementAndGet();
        }
    }

    /** Schedule the next watchdog tick (single-shot; each tick reschedules). */
    private void startWatchdog(int delaySec) {
        scheduleTask(this::checkOnce, delaySec);
    }

    /** جدید: schedules one task on the single shared scheduler, replacing any pending tick. */
    private void scheduleTask(Runnable task, int delaySec) {
        stopWatchdog();
        ScheduledExecutorService s = scheduler;
        if (s == null || s.isShutdown()) {
            s = Executors.newSingleThreadScheduledExecutor();
            scheduler = s;
        }
        watchdogTask = s.schedule(task, delaySec, TimeUnit.SECONDS);
    }

    /** جدید: cancels the pending tick. The scheduler thread is reused, never leaked. */
    private void stopWatchdog() {
        ScheduledFuture<?> f = watchdogTask;
        watchdogTask = null;
        if (f != null) f.cancel(false);
    }

    /**
     * WATCHDOG SELF-KILL FIX:
     * The old code returned early when `starting` was true without rescheduling,
     * so if a bringUp() call lasted longer than CHECK_EVERY_SEC (30 s), the
     * watchdog stopped permanently. Now we always reschedule, even when we skip
     * the actual probe.
     */
    private void checkOnce() {
        synchronized (lock) {
            if (!active || stopping) return;
            if (isStarting()) {
                // A server is starting right now; skip the probe but keep alive.
                rescheduleNormal();
                return;
            }
        }
        // The probe does network I/O (several seconds at worst). It runs OUTSIDE the
        // lock, so a stop request or a server switch is never blocked behind it.
        V2rayCoreManager core = V2rayCoreManager.getInstance();
        final boolean coreUp;
        try {
            coreUp = core.isV2rayCoreRunning();
        } catch (Throwable stateError) {
            // A transient JNI/state-query failure must not kill the scheduled watchdog.
            // Keep the current TUN and retry on the next tick; never fail over on unknown state.
            Log.e(TAG, "watchdog could not read core state; retaining current tunnel", stateError);
            synchronized (lock) {
                if (active && !stopping) rescheduleNormal();
            }
            return;
        }
        ProbeResult pr = coreUp ? probeResult() : ProbeResult.HARD_FAIL;
        recordHealthProbe(pr);

        synchronized (lock) {
            if (!active || stopping) return;
            if (isStarting()) {
                rescheduleNormal();
                return;
            }

            if (pr == ProbeResult.OK) {
                fails = 0;
                listExhaustedStreak = 0;
                healthyStreak++;
                if (healthyStreak == SCORE_WIN_AFTER_CHECKS) {
                    bumpScore(servers.get(currentIdx), +1);
                }
                rescheduleNormal();
                return;
            }

            healthyStreak = 0;
            if (coreUp && pr == ProbeResult.SOFT_FAIL) {
                fails++;
                Log.w(TAG, "soft health-check failure (" + fails + "/" + FAILS_BEFORE_SWITCH + ")");
                if (fails < FAILS_BEFORE_SWITCH) {
                    rescheduleNormal();
                    return;
                }
            } else if (coreUp) {
                Log.w(TAG, "hard health-check failure; switching now");
            }

            fails = 0;
            if (coreUp) bumpScore(servers.get(currentIdx), -2);
            if (servers.size() < 2) {
                if (!coreUp) {
                    retryWholeListLater();
                } else {
                    rescheduleNormal();
                }
                return;
            }
            Log.w(TAG, "switching to the highest-scored eligible backup");
            int next = bestScoredBackupIndex();
            if (next >= 0 && connectFrom(next, true)) {
                saveState();
                rescheduleNormal();
            } else {
                Log.e(TAG, "all servers failed this round");
                retryWholeListLater();
            }
        }
    }

    /**
     * Select the healthiest known backup instead of blindly rotating in list order.
     * Ties retain deterministic circular order after the active server. The
     * active server is excluded; connectFrom() still walks the remaining list
     * if the highest-scored backup cannot be started.
     */
    private int bestScoredBackupIndex() {
        final int count = servers.size();
        if (count < 2 || currentIdx < 0 || currentIdx >= count) return -1;
        int best = -1;
        int bestScore = Integer.MIN_VALUE;
        for (int offset = 1; offset < count; offset++) {
            int index = (currentIdx + offset) % count;
            int score = getScore(servers.get(index));
            if (best < 0 || score > bestScore) {
                best = index;
                bestScore = score;
            }
        }
        return best;
    }

    private void rescheduleNormal() {
        listExhaustedStreak = 0;
        if (!stopping) startWatchdog(CHECK_EVERY_SEC);
    }

    private void retryWholeListLater() {
        if (stopping) return;
        int streakIdx = Math.min(listExhaustedStreak, BACKOFF_SEC.length - 1);
        int base = BACKOFF_SEC[streakIdx];
        // ±10% jitter so many devices do not retry at the same moment
        int delay = Math.max(1, base + (int) Math.round(base * 0.1 * (Math.random() * 2 - 1)));
        listExhaustedStreak++;
        active = false;
        retryWaiting = true;
        lastError = "all servers down; retrying in " + delay + "s";
        Log.w(TAG, lastError);
        updateNotification("در حال تلاش برای اتصال مجدد… (" + delay + "s)");
        emitRuntimeEvidence("degraded", "recovery_failed");
        scheduleTask(this::retryWholeListNow, delay);
    }

    private void retryWholeListNow() {
        synchronized (lock) {
            retryWaiting = false;
            if (stopping || servers.isEmpty()) return;
            Log.i(TAG, "retrying full server list after backoff");
            if (connectFrom(0, true)) {
                saveState();
                rescheduleNormal();
            } else {
                retryWholeListLater();
            }
        }
    }

    /**
     * OK if any probe gets an HTTP answer through the tunnel. In national mode the
     * international probe is skipped: it always fails there, which used to make the
     * watchdog punish good national servers and switch between them forever.
     */
    private void recordHealthProbe(ProbeResult result) {
        final String resultName = result.name().toLowerCase(Locale.US);
        synchronized (healthProbeSnapshotLock) {
            // Publish all fields as one logical sample before any observer can snapshot them.
            healthProbeSamples.incrementAndGet();
            if (result == ProbeResult.OK) healthProbeSuccesses.incrementAndGet();
            else healthProbeFailures.incrementAndGet();
            lastHealthProbeResult = resultName;
        }
        emitRuntimeEvidence(active ? "connected" : "degraded", "health_probe_" + resultName);
    }

    private ProbeResult probeResult() {
        ProbeResult worst = ProbeResult.HARD_FAIL;
        String[] urls = nationalMode ? DOMESTIC_PROBE_URLS : INTERNATIONAL_PROBE_URLS;
        for (String u : urls) {
            ProbeResult r = probeOne(u);
            if (r == ProbeResult.OK) return ProbeResult.OK;
            if (r == ProbeResult.SOFT_FAIL) worst = ProbeResult.SOFT_FAIL;
        }
        return worst;
    }

    private ProbeResult probeOne(String url) {
        HttpURLConnection c = null;
        try {
            Proxy p = new Proxy(Proxy.Type.HTTP,
                    new InetSocketAddress("127.0.0.1", LOCAL_HTTP_PORT));
            c = (HttpURLConnection) new URL(url).openConnection(p);
            c.setConnectTimeout(CHECK_TIMEOUT_MS);
            c.setReadTimeout(CHECK_TIMEOUT_MS);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("User-Agent", "Mozilla/5.0");
            // Any real HTTP answer (2xx, 3xx, even 403) proves the request went through the tunnel.
            int code = c.getResponseCode();
            return (code >= 200 && code < 500) ? ProbeResult.OK : ProbeResult.SOFT_FAIL;
        } catch (ConnectException | NoRouteToHostException e) {
            // جدید: the core is running (checked before probing), so a refused connection to the
            // local port means only that this config has no HTTP inbound. That must not switch
            // servers every 30 s; it counts as a soft failure like any other.
            return ProbeResult.SOFT_FAIL;
        } catch (Exception e) {
            return ProbeResult.SOFT_FAIL;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private ParcelFileDescriptor establish(V2rayConfig cfg) {
        ipv4DefaultRouteConfigured = false;
        ipv6SinkholeRouteConfigured = false;
        configuredDnsServerCount = 0;
        try {
            Builder b = new Builder();
            b.setSession(cfg.REMARK.isEmpty() ? "King VPN" : cfg.REMARK);
            b.setMtu(MTU);
            b.addAddress("26.26.26.1", 30);
            try {
                b.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 126);
                b.addRoute("::", 0);
                ipv6SinkholeRouteConfigured = true;
            } catch (Exception e) {
                Log.w(TAG, "ipv6 sinkhole not supported", e);
            }
            b.addRoute("0.0.0.0", 0);
            ipv4DefaultRouteConfigured = true;
            configuredDnsServerCount = addConfiguredDnsServers(b, cfg.V2RAY_FULL_JSON_CONFIG);
            // FIX #49: the app is NOT excluded from the tunnel. Its own requests (e.g. the ASN
            // lookup in nat_ultra.dart, which uses DIRECT) must go through the VPN, otherwise they
            // show the real IP. Only the core's outbound sockets are exempt, via protect() in onProtect.
            return b.establish();
        } catch (Exception e) {
            ipv4DefaultRouteConfigured = false;
            ipv6SinkholeRouteConfigured = false;
            configuredDnsServerCount = 0;
            Log.e(TAG, "establish failed", e);
            lastError = "establish failed: " + e.getMessage();
            return null;
        }
    }

    /** جدید: wires libv2ray exactly once per process. */
    private void wireCoreOnce() {
        synchronized (KingVpnService.class) {
            if (coreWired) return;
            V2rayCoreManager.getInstance().setUpListener(this);
            coreWired = true;
        }
    }

    /**
     * جدید: the plugin calls startForeground(1) inside startCore() and shows its own
     * notification whose button points to the plugin's VPN service. That service's
     * onCreate() would call setUpListener() and orphan our core. Remove it: our own
     * notification (id 42) is the foreground one and has our own stop button.
     */
    private void cancelPluginNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(PLUGIN_NOTIF_ID);
        } catch (Throwable t) {
            Log.w(TAG, "cancel plugin notification failed", t);
        }
    }

    private boolean startForegroundSafe(String remark) {
        return updateNotification(remark == null || remark.isEmpty() ? "متصل است" : remark);
    }

    private boolean updateNotification(String text) {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
                if (nm == null) throw new IllegalStateException("NotificationManager unavailable");
                NotificationChannel ch = new NotificationChannel(
                        CHANNEL_ID, "King VPN", NotificationManager.IMPORTANCE_LOW);
                nm.createNotificationChannel(ch);
            }
            Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, CHANNEL_ID)
                    : new Notification.Builder(this);
            nb.setContentTitle("King VPN")
                    .setContentText(text)
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setOngoing(true);

            // جدید: the stop button now targets THIS service (was the plugin's VPN service).
            Intent stop = new Intent(this, KingVpnService.class);
            stop.setAction(ACTION_STOP);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT
                    | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
            PendingIntent stopPi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? PendingIntent.getForegroundService(this, 1, stop, flags)
                    : PendingIntent.getService(this, 1, stop, flags);
            nb.addAction(0, "قطع", stopPi); // جدید

            // Plain startForeground: no typed variant, so no separate retry is needed.
            startForeground(NOTIF_ID, nb.build());
            return true;
        } catch (Throwable e) {
            Log.e(TAG, "foreground notification failed", e);
            return false;
        }
    }

    private void stopEverything() {
        synchronized (lock) {
            // Supersede every attempt first: a stale one that returns later does nothing.
            stopping = true;
            attemptSeq.incrementAndGet();
            active = false;
            retryWaiting = false;
            stopWatchdog(); // جدید: cancel only; the shared scheduler is closed in onDestroy

            boolean locked = false;
            try {
                locked = coreLock.tryLock(STOP_LOCK_WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            if (locked) {
                try {
                    boolean stopped = stopCoreNow();
                    if (stopped) closeTun();
                } catch (Exception e) {
                    Log.e(TAG, "stopEverything core stop failed", e);
                } finally {
                    coreLock.unlock();
                }
            } else {
                // An attempt is still inside a native call. Never touch the core or the
                // TUN from here: that attempt is stale now and will stop the core and
                // close its TUN itself as soon as it returns.
                Log.w(TAG, "core busy in a previous attempt; leaving it to that attempt");
                lastError = "core busy from a previous attempt";
            }
            clearState();
            servers.clear();
            try {
                stopForeground(true);
            } catch (Exception ignored) {
            }
            stopSelf();
            stopping = false;
            final long stoppedAttempt = stoppedAttemptId;
            stoppedAttemptId = -1;
            emit("STOPPED", "", stoppedAttempt);
        }
    }

    private void closeTun() {
        synchronized (tunLock) {
            closeQuietly(tun);
            tun = null;
            ipv4DefaultRouteConfigured = false;
            ipv6SinkholeRouteConfigured = false;
            configuredDnsServerCount = 0;
        }
    }

    private int addConfiguredDnsServers(Builder builder, String config) {
        int added = 0;
        try {
            JSONObject root = new JSONObject(config == null ? "" : config);
            JSONObject dns = root.optJSONObject("dns");
            JSONArray servers = dns == null ? null : dns.optJSONArray("servers");
            if (servers == null) return 0;
            for (int i = 0; i < servers.length(); i++) {
                Object entry = servers.opt(i);
                String candidate = null;
                if (entry instanceof String) {
                    candidate = (String) entry;
                } else if (entry instanceof JSONObject) {
                    candidate = ((JSONObject) entry).optString("address", null);
                }
                if (!isPlainIpAddress(candidate)) continue;
                try {
                    builder.addDnsServer(candidate.trim());
                    added++;
                } catch (Exception invalidDnsServer) {
                    Log.w(TAG, "Skipping invalid configured DNS server", invalidDnsServer);
                }
            }
        } catch (Exception parseError) {
            Log.w(TAG, "Unable to read configured DNS server list", parseError);
        }
        return added;
    }

    private static boolean isPlainIpAddress(String value) {
        if (value == null) return false;
        String host = value.trim();
        if (host.isEmpty() || host.contains("/") || host.contains("://")) return false;
        if (host.contains(":")) {
            return host.length() <= 45 && host.matches("^[0-9a-fA-F:]+$");
        }
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) return false;
        try {
            for (String part : parts) {
                if (part.isEmpty() || part.length() > 3) return false;
                int octet = Integer.parseInt(part);
                if (octet < 0 || octet > 255) return false;
            }
            return true;
        } catch (NumberFormatException invalid) {
            return false;
        }
    }

    private void saveState() {
        try {
            JSONArray arr = new JSONArray();
            for (Srv s : servers) {
                JSONObject o = new JSONObject();
                o.put("config", s.config);
                o.put("remark", s.remark);
                o.put("addr", s.addr);
                o.put("port", s.port);
                arr.put(o);
            }
            SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
            sp.edit().putString("list", arr.toString())
                    .putInt("idx", currentIdx)
                    .putBoolean("national", nationalMode)
                    .apply();
        } catch (Exception e) {
            Log.w(TAG, "saveState failed", e);
        }
    }

    private boolean loadState() {
        try {
            SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
            String raw = sp.getString("list", "");
            if (raw == null || raw.isEmpty()) return false;
            JSONArray arr = new JSONArray(raw);
            servers.clear();
            for (int i = 0; i < arr.length(); i++) {                JSONObject o = arr.getJSONObject(i);
                servers.add(new Srv(o.optString("config"), o.optString("remark"),
                        o.optString("addr"), o.optString("port")));
            }
            currentIdx = Math.max(0, Math.min(sp.getInt("idx", 0), servers.size() - 1));
            listExhaustedStreak = 0;
            healthyStreak = 0;
            nationalMode = sp.getBoolean("national", false);            return !servers.isEmpty();
        } catch (Exception e) {
            Log.w(TAG, "loadState failed", e);
            return false;
        }
    }

    private void clearState() {
        try {
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().clear().apply();
        } catch (Exception ignored) {
        }
    }

    private int getScore(Srv s) {
        try {
            SharedPreferences sp = getSharedPreferences(SCORE_PREFS, MODE_PRIVATE);
            return sp.getInt(s.scoreKey(), 0);
        } catch (Exception e) {
            return 0;
        }
    }

    private void bumpScore(Srv s, int delta) {
        try {
            String key = s.scoreKey();
            if (key.equals(":")) return;
            SharedPreferences sp = getSharedPreferences(SCORE_PREFS, MODE_PRIVATE);
            int v = sp.getInt(key, 0) + delta;
            if (v < SCORE_MIN) v = SCORE_MIN;
            if (v > SCORE_MAX) v = SCORE_MAX;
            sp.edit().putInt(key, v).apply();
        } catch (Exception e) {
            Log.w(TAG, "bumpScore failed", e);
        }
    }

    private void sortByScoreDesc(List<Srv> backups) {
        try {
            Collections.sort(backups, new Comparator<Srv>() {
                @Override
                public int compare(Srv a, Srv b) {
                    return Integer.compare(getScore(b), getScore(a));
                }
            });
        } catch (Exception e) {
            Log.w(TAG, "sortByScoreDesc failed (keeping original order)", e);
        }
    }

    private static List<Srv> parseBackups(String raw) {
        List<Srv> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length() && out.size() < MAX_BACKUPS; i++) {
                JSONObject o = arr.getJSONObject(i);
                String cfg = o.optString("config", "");
                if (!cfg.isEmpty()) {
                    out.add(new Srv(cfg, o.optString("remark"),
                            o.optString("addr"), o.optString("port")));
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "bad backups list", e);
        }
        return out;
    }

    @Override
    public void onRevoke() {
        // Another VPN took over: stop our core and free the TUN, without blocking the main thread.
        requestStop();
        submit(this::stopEverything);
    }

    @Override
    public void onDestroy() {
        if (xrayTrafficReceiverRegistered) {
            try { unregisterReceiver(xrayTrafficReceiver); }
            catch (IllegalArgumentException ignored) { /* already unregistered */ }
            xrayTrafficReceiverRegistered = false;
        }
        if (instance == this) instance = null; // جدید
        stopWatchdog();
        requestStop();
        ScheduledExecutorService sch = scheduler; // جدید: close the scheduler thread for good
        scheduler = null;
        if (sch != null) sch.shutdownNow();
        // The core must stop so its local ports are released. Run it on the worker; shutdown()
        // still runs queued tasks, so this does not block the main thread.
        boolean fallbackStop = false;
        synchronized (workerLock) {
            ExecutorService ex = worker;
            worker = null;
            if (ex != null) {
                try {
                    // Queue cleanup before shutdown while submissions are excluded by workerLock.
                    ex.execute(this::stopEverything);
                } catch (java.util.concurrent.RejectedExecutionException e) {
                    Log.w(TAG, "worker rejected final cleanup; using fallback", e);
                    fallbackStop = true;
                } finally {
                    ex.shutdown();
                }
            } else {
                fallbackStop = true;
            }
        }
        if (fallbackStop) runFallback(this::stopEverything);
        super.onDestroy();
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }

    // ---- V2rayServicesListener ----
    @Override
    public boolean onProtect(int socket) {
        try {
            return protect(socket);
        } catch (Throwable t) {
            Log.w(TAG, "protect socket failed", t);
            return false;
        }
    }

    @Override
    public Service getService() {
        return this;
    }

    @Override
    public void startService() {
        // Not needed: start is driven by ACTION_START or resume.
    }

    @Override
    public void stopService() {
        if (isStarting() || stopping || !active) return;
        Log.w(TAG, "core stopped by itself; watchdog will fail over");
        lastError = "core stopped by itself";
    }
}