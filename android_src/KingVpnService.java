package com.kingvpn.king_vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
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
import java.util.LinkedHashSet;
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
    /** Package names intentionally excluded from the VPN by the user's app-routing profile. */
    public static final String EXTRA_BYPASS_APPS = "blocked_apps";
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
    /** Immutable compatibility mirror of the current routing profile. */
    private volatile List<String> bypassApplications = Collections.emptyList();
    private volatile RoutingProfile routingProfile =
            new RoutingProfile(false, Collections.<String>emptyList());
    private static ParcelFileDescriptor tun = null;
    // جدید: ONE scheduler for the whole service (was a new executor per tick, never closed)
    private volatile ScheduledExecutorService scheduler = null;
    // جدید: the pending watchdog tick; cancelled when replaced
    private volatile ScheduledFuture<?> watchdogTask = null;
    /** Attempt id of the start that is currently active; sent with every status message. */
    private volatile int activeAttemptId = 0;
    // Native ownership token; Dart attempt ids can be reused after engine restart.
    private long requestGenerationSeq = 0L;
    private volatile long activeRequestGeneration = 0L;
    private int currentIdx = 0;
    private int fails = 0;
    private int listExhaustedStreak = 0;
    private int healthyStreak = 0;
    private volatile boolean active = false;
    private volatile boolean stopping = false;
    private volatile boolean retryWaiting = false;
    /** Latest Android start id; stopSelfResult must not cancel a newer command. */
    private volatile int latestStartId = 0;
    // ---- Core ownership -------------------------------------------------------
    // The V2Ray core is ONE native instance and the TUN is ONE fd. The server-state
    // lock is never held while waiting for coreLock/native calls. The core lock may
    // nest only into tunLock; request ownership is checked through lifecycleLock
    // without holding it while waiting for coreLock. This prevents a worker startup
    // from blocking the Android main thread or wedging crash recovery persistence.
    private static final ReentrantLock coreLock = new ReentrantLock();
    /** Every new attempt, every stop and every timeout increments this. */
    private final AtomicInteger attemptSeq = new AtomicInteger(0);
    /** Generation owned by the most recently requested stop; queued cleanup must not mint one. */
    private volatile int requestedStopGeneration = 0;
    /** bringUp calls that have not returned yet, orphans included. */
    private static final AtomicInteger inFlight = new AtomicInteger(0);
    /** True while a stopCore call is still running on its thread (it may hang). Core is fenced. */
    private static volatile boolean coreStopping = false;
    /** Close the TUN only after a timed-out native stop has actually returned. */
    private static boolean closeTunAfterCoreStop = false;
    /**
     * A native call (startCore/stopCore) that does not return cannot be killed from Java.
     * If one stays busy longer than HUNG_NATIVE_MS, the only real recovery is a fresh
     * process: the Go runtime behind the core cannot be reset in place. We save the
     * state first, then end the process; START_STICKY makes Android restart the service,
     * and resumeSaved() reconnects from the saved list.
     */
    private static final long HUNG_NATIVE_MS = 45_000L;
    /** Separate durable latch: stop requests must survive a process death before cleanup. */
    private static final String CONTROL_PREFS = "king_vpn_control";
    private static final String KEY_USER_STOPPED = "user_stopped";

    private static final AtomicLong nativeToken = new AtomicLong(0);
    private static volatile boolean nativeBusy = false;
    private static final AtomicBoolean recovering = new AtomicBoolean(false);
    /** True when the user asked to stop. A restart after a hang must not resume the connection. */
    private volatile boolean userStopped = false;
    /** How long a stop waits for coreLock before it leaves the core to the attempt holding it. */
    private static final long STOP_LOCK_WAIT_MS = 3000L;
    /** How long one stopCore call may take before the core is considered fenced. */
    private static final long STOP_CORE_WAIT_MS = 3000L;
    /** Guards the TUN handle only. Never acquire `lock` while holding this. */
    private static final Object tunLock = new Object();
    /** Single worker: all start/stop/resume work runs here, never on the main thread. */
    private volatile ExecutorService worker = null;
    /** Serializes worker submission with onDestroy() detaching and shutting it down. */
    private final Object workerLock = new Object();
    /** Serializes watchdog creation/cancellation with service destruction. */
    private final Object schedulerLock = new Object();
    private volatile boolean serviceDestroyed = false;
    private final AtomicInteger forcedStopGeneration = new AtomicInteger(Integer.MIN_VALUE);
    /** Serializes the tiny stop-vs-connected state transition, never network/native work. */
    private final Object lifecycleLock = new Object();

    /** Persisted national-mode flag (see EXTRA_NATIONAL). */
    private volatile boolean nationalMode = false;

    /** Last error message for Dart diagnostics (populated on failures). */
    private volatile String lastError = "";

    /** Diagnostic accessor for the last failure message. */
    public String getLastError() { return lastError; }

    /** جدید: receives start/stop outcomes; MainActivity forwards them to Dart. */
    public interface StatusSink {
        void onStatus(String state, String error, int attempt);
    }
    /** جدید: set by MainActivity. States: CONNECTED, FAILED, STOPPED. */
    public static volatile StatusSink statusSink = null;
    /** جدید: the running instance, so the app can stop it directly (no background startService). */
    public static volatile KingVpnService instance = null;

    /** جدید: sends a status to Dart if a sink is registered. Never throws. */
    private void emit(String state, String error, int attempt) {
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
        requestStopAndPersist("app stop");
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

    /** One immutable routing snapshot; readers never take the lifecycle/server lock. */
    private static final class RoutingProfile {
        final boolean national;
        final List<String> bypassApps;

        RoutingProfile(boolean national, List<String> bypassApps) {
            this.national = national;
            List<String> copy = bypassApps == null
                    ? Collections.<String>emptyList()
                    : new ArrayList<>(bypassApps);
            this.bypassApps = Collections.unmodifiableList(copy);
        }
    }

    private enum ProbeResult { OK, SOFT_FAIL, HARD_FAIL }

    @Override
    public void onCreate() {
        super.onCreate();
        worker = Executors.newSingleThreadExecutor();
        serviceDestroyed = false;
        synchronized (KingVpnService.class) {
            instance = this;
        }
        try {
            wireCoreOnce();
        } catch (Throwable error) {
            lastError = "V2Ray listener setup failed: " + error.getMessage();
            Log.e(TAG, lastError, error);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        latestStartId = startId;
        // Keep this method short: it runs on the main thread, and the system
        // expects a foreground service to be promoted within a few seconds.
        if (intent == null) {
            // Re-check consent before restoring persisted state. A sticky restart must
            // never attempt to resurrect a tunnel after Android revoked VPN permission.
            if (VpnService.prepare(this) != null) {
                Log.w(TAG, "VPN consent missing during sticky restart; refusing recovery");
                requestStop();
                invalidateRecoveryAfterStartFailure("VPN consent missing during sticky restart");
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            // Android restarted the service (START_STICKY): promote immediately on the
            // main thread before queuing recovery, otherwise a busy worker can miss the
            // foreground-service deadline and Android may terminate the VPN process.
            if (!startForegroundSafe("در حال بازیابی اتصال…")) {
                requestStop();
                invalidateRecoveryAfterStartFailure("Unable to enter foreground mode during VPN service recovery");
                Log.e(TAG, lastError);
                submit(this::stopEverything);
                return START_NOT_STICKY;
            }
            // An explicit user stop is durable across process death. Never let a
            // queued START_STICKY/null-intent restart resurrect the previous tunnel.
            if (hasPersistedUserStopMarker()) {
                Log.i(TAG, "ignoring sticky restart after explicit user stop");
                requestStop();
                submit(this::stopEverything);
                return START_NOT_STICKY;
            }
            // No Dart attempt is waiting for it, so its status uses attempt 0 (accepted by all).
            final long recoveryGeneration;
            synchronized (lifecycleLock) {
                recoveryGeneration = ++requestGenerationSeq;
                activeAttemptId = 0;
                activeRequestGeneration = recoveryGeneration;
            }
            submit(() -> resumeSaved(0, recoveryGeneration));
            return START_STICKY;
        }
        // Any non-null intent may have been delivered through startForegroundService().
        // Promote before inspecting the action or validating its payload: malformed or
        // unknown commands must not leave Android's foreground-start deadline unsatisfied.
        if (!startForegroundSafe("در حال آماده‌سازی اتصال…")) {
            requestStop();
            invalidateRecoveryAfterStartFailure("Unable to enter foreground mode before processing VPN command");
            Log.e(TAG, lastError);
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }

        String action = intent.getAction();
        if (ACTION_STOP.equals(action)) {
            // ACTION_STOP may itself arrive through startForegroundService; satisfy the
            // same deadline before asynchronous shutdown work is queued.
            // If the dedicated stop latch cannot be committed, synchronously erase
            // the resumable VPN configuration as a second line of defense. Do not
            // silently rely on the worker cleanup: Android may kill this process first.
            // Invalidate in-flight startup under lifecycleLock before persisting the
            // stop latch. A worker may release the latch only while holding that same
            // lock and proving its request is still current.
            requestStopAndPersist("STOP command");

            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            // Reject unknown commands as a durable stop. Merely removing the
            // foreground notification can leave an active core/TUN alive until
            // Android eventually destroys the service, and must not permit sticky
            // recovery to resurrect the previous session.
            Log.w(TAG, "unknown VPN service action; stopping current session");
            requestStopAndPersist("unknown service action");

            submit(this::stopEverything);
            return START_NOT_STICKY;
        }

        String json = intent.getStringExtra(EXTRA_CONFIG);
        if (json == null || json.isEmpty()) {
            Log.e(TAG, "start without config");
            requestStop();
            invalidateRecoveryAfterStartFailure("start called with empty config");
            // جدید: startForegroundService requires startForeground() within 5 s, or Android
            // kills the process with ForegroundServiceDidNotStartInTimeException.
            updateNotification("خطا: تنظیمات سرور خالی است");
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
        // Fence every older start BEFORE writing the durable latch. Otherwise an
        // older worker can release user_stopped=false in the gap between these two
        // operations and re-enable sticky recovery for the previous server list.
        final int startGeneration;
        final long startRequestGeneration;
        synchronized (lifecycleLock) {
            startGeneration = attemptSeq.incrementAndGet();
            startRequestGeneration = ++requestGenerationSeq;
            activeRequestGeneration = startRequestGeneration;
            userStopped = true;
            stopping = true;
            active = false;
            retryWaiting = false;
        }

        // Keep sticky recovery blocked until the worker has durably stored this
        // exact request's server list. Process death before that commit must not
        // restore the previous session.
        if (!persistUserStopMarker(true)) {
            requestStop();
            invalidateRecoveryAfterStartFailure("Unable to latch recovery while preparing VPN startup");
            emit("FAILED", lastError, intent.getIntExtra(EXTRA_ATTEMPT, 0));
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        final List<String> requestedBypassApplications;
        try {
            requestedBypassApplications = sanitizePackageNames(
                    intent.getStringArrayListExtra(EXTRA_BYPASS_APPS));
        } catch (IllegalArgumentException invalidPackages) {
            lastError = "Invalid per-app routing package list: " + invalidPackages.getMessage();
            Log.e(TAG, lastError);
            requestStopAndPersist("invalid per-app routing package list");
            emit("FAILED", lastError, intent.getIntExtra(EXTRA_ATTEMPT, 0));
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        // Publish one immutable profile atomically. The service worker may be
        // inside a bounded/native startup while this command arrives; the Android
        // main thread must never wait for that worker's long critical section.
        final RoutingProfile requestedProfile = new RoutingProfile(
                intent.getBooleanExtra(EXTRA_NATIONAL, false),
                requestedBypassApplications);

        // A concurrent Stop/revocation may have arrived while commit() was running.
        // Publish the profile only if this exact generation still owns the Start.
        final boolean startActivated;
        synchronized (lifecycleLock) {
            startActivated = attemptSeq.get() == startGeneration
                    && activeRequestGeneration == startRequestGeneration
                    && userStopped && stopping;
            if (startActivated) {
                activeAttemptId = intent.getIntExtra(EXTRA_ATTEMPT, 0);
                routingProfile = requestedProfile;
                nationalMode = requestedProfile.national;
                bypassApplications = requestedProfile.bypassApps;
                userStopped = false;
                // The durable latch remains true until startFlow commits the new list.
                stopping = false;
            }
        }
        if (!startActivated) {
            Log.i(TAG, "explicit Start superseded before activation; preserving newer lifecycle request");
            emit("FAILED", "VPN start superseded by a newer stop or lifecycle request",
                    intent.getIntExtra(EXTRA_ATTEMPT, 0));
            return START_NOT_STICKY;
        }

        if (!startForegroundSafe(first.remark)) {
            requestStop();
            invalidateRecoveryAfterStartFailure("Unable to enter foreground mode; VPN startup was refused");
            Log.e(TAG, lastError);
            emit("FAILED", lastError, activeAttemptId);
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        final int attempt = activeAttemptId; // مشکل ۹: شناسه‌ی همین شروع، نه فیلد سراسری بعدی
        submit(() -> startFlow(first, backups, attempt, startRequestGeneration));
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
    private void runFallback(Runnable r) {
        Thread t = new Thread(r, "KingVpnService-fallback");
        t.setDaemon(true);
        t.start();
    }

    /** Worker side of ACTION_START: publish state briefly, then perform native work unlocked. */
    private void startFlow(Srv first, List<Srv> backups, int attempt, long requestGeneration) {
        if (!isRequestCurrent(attempt, requestGeneration)) return;

        if (VpnService.prepare(this) != null) {
            if (!requestStopIfCurrent(attempt, requestGeneration)) return;
            lastError = "VPN permission not granted";
            Log.e(TAG, lastError);
            invalidateRecoveryAfterStartFailure(lastError);
            emit("FAILED", lastError, attempt);
            stopEverything();
            return;
        }

        synchronized (lock) {
            if (!isRequestCurrent(attempt, requestGeneration)) return;
            stopWatchdog();
            listExhaustedStreak = 0;
            healthyStreak = 0;
            servers.clear();
            servers.add(first);
            for (Srv backup : backups) {
                if (servers.size() >= MAX_BACKUPS + 1) break;
                if (!backup.config.equals(first.config)) servers.add(backup);
            }
            currentIdx = 0;
            fails = 0;
        }

        if (!saveStateDurably()) {
            if (!requestStopIfCurrent(attempt, requestGeneration)) return;
            lastError = "Unable to durably save the new VPN server list";
            invalidateRecoveryAfterStartFailure(lastError);
            emit("FAILED", lastError, attempt);
            stopEverything();
            return;
        }

        boolean recoveryEnabled = false;
        synchronized (lifecycleLock) {
            if (isRequestCurrentLocked(attempt, requestGeneration)) {
                recoveryEnabled = persistUserStopMarker(false);
            }
        }
        if (!recoveryEnabled) {
            if (!requestStopIfCurrent(attempt, requestGeneration)) return;
            lastError = "Unable to enable recovery for the current committed VPN server list";
            invalidateRecoveryAfterStartFailure(lastError);
            emit("FAILED", lastError, attempt);
            stopEverything();
            return;
        }

        // Never hold the server lock while a bring-up thread waits for coreLock/native work.
        // recoverWedgedCore() must be able to persist state and terminate a wedged process.
        if (connectFrom(0, attempt, requestGeneration)) {
            boolean publishConnected = false;
            synchronized (lock) {
                synchronized (lifecycleLock) {
                    if (isRequestCurrentLocked(attempt, requestGeneration)) {
                        if (!saveStateDurably()) {
                            Log.e(TAG, "could not durably persist selected server after connection");
                        }
                        startWatchdog(CHECK_EVERY_SEC);
                        publishConnected = true;
                    }
                }
            }
            if (publishConnected) emit("CONNECTED", "", attempt);
        } else {
            if (!requestStopIfCurrent(attempt, requestGeneration)) return;
            lastError = "no server could be started";
            Log.e(TAG, lastError);
            emit("FAILED", lastError, attempt);
            if (!persistStopStateIfCurrent("all servers failed")) {
                Log.e(TAG, "could not persist stop intent after all servers failed");
            }
            stopEverything();
        }
    }

    private void resumeSaved(int recoveryAttempt, long requestGeneration) {
        if (!isRequestCurrent(recoveryAttempt, requestGeneration)) return;

        final boolean loaded;
        final int restoreIndex;
        synchronized (lock) {
            if (!isRequestCurrent(recoveryAttempt, requestGeneration)) return;
            loaded = loadState(recoveryAttempt, requestGeneration);
            restoreIndex = loaded ? currentIdx : 0;
        }
        if (!loaded) {
            if (!requestStopIfCurrent(recoveryAttempt, requestGeneration)) return;
            lastError = "No valid saved VPN state is available for sticky recovery";
            Log.w(TAG, lastError);
            invalidateRecoveryAfterStartFailure(lastError);
            emit("FAILED", lastError, recoveryAttempt);
            stopEverything();
            return;
        }

        if (connectFrom(restoreIndex, recoveryAttempt, requestGeneration)) {
            synchronized (lock) {
                synchronized (lifecycleLock) {
                    if (isRequestCurrentLocked(recoveryAttempt, requestGeneration)) {
                        if (!saveStateDurably()) {
                            Log.e(TAG, "could not durably persist restored server index");
                        }
                        startWatchdog(CHECK_EVERY_SEC);
                    }
                }
            }
            return;
        }

        if (!requestStopIfCurrent(recoveryAttempt, requestGeneration)) return;
        lastError = "Saved VPN state could not be restored";
        emit("FAILED", lastError, recoveryAttempt);
        stopEverything();
    }

    private boolean persistUserStopMarker(boolean stoppedByUser) {
        try {
            boolean saved = getSharedPreferences(CONTROL_PREFS, MODE_PRIVATE)
                    .edit().putBoolean(KEY_USER_STOPPED, stoppedByUser).commit();
            if (!saved) Log.e(TAG, "could not persist explicit user-stop marker");
            return saved;
        } catch (Exception e) {
            Log.e(TAG, "failed to persist explicit user-stop marker", e);
            return false;
        }
    }

    /**
     * Fail closed before asynchronous cleanup when a start command is rejected.
     * The durable stop latch prevents START_STICKY from reviving an older saved
     * tunnel if Android kills this process before the worker can clear state.
     */
    private void invalidateRecoveryAfterStartFailure(String reason) {
        lastError = reason;
        synchronized (lifecycleLock) {
            // A delayed failure from an obsolete Start must not invalidate a newer
            // Start's recovery state. requestStopIfCurrent()/requestStop() owns this
            // exact stop generation before the durable writes are allowed.
            if (!stopping || !userStopped || attemptSeq.get() != requestedStopGeneration) {
                Log.i(TAG, "skipping stale recovery invalidation: " + reason);
                return;
            }
            boolean markerSaved = persistUserStopMarker(true);
            boolean stateCleared = clearStateDurably();
            if (!markerSaved || !stateCleared) {
                Log.e(TAG, "failed to fully invalidate sticky recovery after start failure"
                        + " (markerSaved=" + markerSaved + ", stateCleared=" + stateCleared + ")");
            }
        }
    }

    /**
     * Persist an explicit Stop while holding lifecycleLock across both ownership
     * invalidation and the durable write. Without this critical section, a delayed
     * Stop marker can overwrite a newer Start's later user_stopped=false commit.
     */
    private void requestStopAndPersist(String context) {
        synchronized (lifecycleLock) {
            requestStop();
            if (!persistUserStopMarker(true) && !clearStateDurably()) {
                Log.e(TAG, context + " could not persist stop marker or clear recovery state");
            }
        }
    }

    /** Persist only if the currently active stop generation still owns the service. */
    private boolean persistStopStateIfCurrent(String context) {
        synchronized (lifecycleLock) {
            if (!stopping || !userStopped || attemptSeq.get() != requestedStopGeneration) {
                Log.i(TAG, "skipping stale stop-state persistence: " + context);
                return false;
            }
            if (!persistUserStopMarker(true) && !clearStateDurably()) {
                Log.e(TAG, context + " could not persist stop marker or clear recovery state");
                return false;
            }
            return true;
        }
    }

    private boolean hasPersistedUserStopMarker() {
        try {
            return getSharedPreferences(CONTROL_PREFS, MODE_PRIVATE)
                    .getBoolean(KEY_USER_STOPPED, false);
        } catch (Exception e) {
            Log.e(TAG, "failed to read explicit user-stop marker", e);
            // Fail closed: do not reconnect if the stop intent cannot be verified.
            return true;
        }
    }

    private void requestStop() {
        synchronized (lifecycleLock) {
            userStopped = true;
            stopping = true;
            active = false;
            retryWaiting = false;
            // Capture the generation now. A delayed cleanup must never supersede
            // a newer Start by incrementing the generation when it eventually runs.
            requestedStopGeneration = attemptSeq.incrementAndGet();
        }
    }

    /**
     * Stop only the attempt that is still the active owner. A stale worker must
     * never cancel a newer Start merely because its own startup path failed.
     */
    private boolean requestStopIfCurrent(int attempt, long requestGeneration) {
        synchronized (lifecycleLock) {
            if (attempt != activeAttemptId
                    || requestGeneration != activeRequestGeneration
                    || stopping || userStopped) {
                return false;
            }
            userStopped = true;
            stopping = true;
            active = false;
            retryWaiting = false;
            requestedStopGeneration = attemptSeq.incrementAndGet();
            return true;
        }
    }

    /** Request-scoped variant used by explicit starts; stale requests cannot keep failing over. */
    private boolean isRequestCurrentLocked(int attempt, long requestGeneration) {
        return !stopping && !userStopped
                && instance == this
                && attempt == activeAttemptId
                && requestGeneration == activeRequestGeneration;
    }

    private boolean isRequestCurrent(int attempt, long requestGeneration) {
        synchronized (lifecycleLock) {
            return isRequestCurrentLocked(attempt, requestGeneration);
        }
    }

    /** Request-scoped failover uses an immutable server snapshot and no long-held lock. */
    private boolean connectFrom(int first, int requestAttempt, long requestGeneration) {
        final List<Srv> serverSnapshot;
        synchronized (lock) {
            if (requestAttempt != activeAttemptId
                    || requestGeneration != activeRequestGeneration
                    || !isRequestCurrent(requestAttempt, requestGeneration)) return false;
            serverSnapshot = new ArrayList<>(servers);
        }
        final int count = serverSnapshot.size();
        if (count == 0) return false;

        for (int offset = 0; offset < count; offset++) {
            if (!isRequestCurrent(requestAttempt, requestGeneration)) return false;
            int index = (first + offset) % count;
            Srv server = serverSnapshot.get(index);
            Log.i(TAG, "starting server " + index + "/" + count + " " + server.remark);

            if (bringUpWithTimeout(server, requestAttempt, requestGeneration)) {
                synchronized (lock) {
                    synchronized (lifecycleLock) {
                        if (!isRequestCurrentLocked(requestAttempt, requestGeneration)) return false;
                        currentIdx = index;
                        fails = 0;
                        healthyStreak = 0;
                        retryWaiting = false;
                        active = true;
                    }
                }

                if (!startForegroundSafe(server.remark)) {
                    lastError = "VPN core started but foreground notification update failed";
                    Log.e(TAG, lastError);
                    final boolean ownsStop =
                            requestStopIfCurrent(requestAttempt, requestGeneration);
                    if (!ownsStop) return false;
                    if (!persistStopStateIfCurrent("foreground update failure")) {
                        Log.e(TAG, "foreground failure could not persist stop intent or clear recovery state");
                    }
                    stopEverything();
                    return false;
                }
                cancelPluginNotification();
                return true;
            }
            Log.w(TAG, "server failed to start: " + server.remark);
        }
        return false;
    }

    private boolean bringUpWithTimeout(
            Srv server, int requestAttempt, long requestGeneration) {
        final int myAttempt;
        synchronized (lifecycleLock) {
            if (!isRequestCurrentLocked(requestAttempt, requestGeneration)) return false;
            myAttempt = attemptSeq.incrementAndGet();
        }

        final boolean[] result = {false};
        final Object waitLock = new Object();
        final boolean[] done = {false};

        Thread attemptThread = new Thread(() -> {
            boolean ok = false;
            try {
                ok = bringUp(server, myAttempt, requestAttempt, requestGeneration);
            } catch (Throwable error) {
                Log.e(TAG, "bringUp threw", error);
                if (isRequestCurrent(requestAttempt, requestGeneration)) {
                    lastError = "bringUp: " + error.getMessage();
                }
            } finally {
                synchronized (waitLock) {
                    result[0] = ok;
                    done[0] = true;
                    waitLock.notifyAll();
                }
            }
        }, "KingVpnBringUp");
        attemptThread.setDaemon(true);
        attemptThread.start();

        synchronized (waitLock) {
            long deadline = System.currentTimeMillis() + BRING_UP_TIMEOUT_MS;
            while (!done[0]) {
                if (!isRequestCurrent(requestAttempt, requestGeneration)) break;
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) break;
                try {
                    waitLock.wait(Math.min(remaining, 100L));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            if (done[0]) return result[0];
        }

        boolean stillCurrent;
        synchronized (lifecycleLock) {
            stillCurrent = isRequestCurrentLocked(requestAttempt, requestGeneration);
            // A stop/new start already invalidated this attempt. Do not increment
            // attemptSeq again or steal the stop generation from stopEverything().
            if (stillCurrent) attemptSeq.incrementAndGet();
        }
        if (!stillCurrent) {
            Log.i(TAG, "bringUp wait ended after stop or request supersession: " + server.remark);
            return false;
        }

        lastError = "bringUp timed out after " + (BRING_UP_TIMEOUT_MS / 1000) + "s";
        Log.e(TAG, lastError + " for " + server.remark);
        return false;
    }

    private static void closeQuietly(ParcelFileDescriptor fd) {
        if (fd == null) return;
        try { fd.close(); } catch (Exception ignored) {}
    }

    /** True only for the newest attempt, while no stop is in progress. */
    /** True only while both the native attempt token and its owning request remain current. */
    private boolean isCurrent(
            int myAttempt, int requestAttempt, long requestGeneration) {
        synchronized (lifecycleLock) {
            return myAttempt == attemptSeq.get()
                    && isRequestCurrentLocked(requestAttempt, requestGeneration);
        }
    }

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
            if (userStopped) {
                // killProcess follows immediately; apply() is asynchronous and may lose
                // the stop state before Android performs a sticky service restart.
                if (!clearStateDurably()) {
                    Log.e(TAG, "could not durably clear recovery state before process restart");
                }
            } else {
                if (!saveStateDurably()) {
                    Log.e(TAG, "could not durably save VPN state before native process restart");
                }
            }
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
    private boolean bringUp(
            Srv server, int myAttempt, int requestAttempt, long requestGeneration) {
        inFlight.incrementAndGet();
        coreLock.lock();
        try {
            if (!isCurrent(myAttempt, requestAttempt, requestGeneration)) return false;

            V2rayConfig config = new V2rayConfig();
            config.V2RAY_FULL_JSON_CONFIG = server.config;
            config.REMARK = server.remark;
            config.CONNECTED_V2RAY_SERVER_ADDRESS = server.addr;
            config.CONNECTED_V2RAY_SERVER_PORT = server.port;
            config.APPLICATION_NAME = "King VPN";
            config.NOTIFICATION_DISCONNECT_BUTTON_NAME = "قطع";
            config.ENABLE_TRAFFIC_STATICS = true;

            V2rayCoreManager core = V2rayCoreManager.getInstance();
            // Rebind only the listener reference. Never rebuild the native controller.
            core.v2rayServicesListener = this;

            if (core.isV2rayCoreRunning()) {
                stopCoreNow();
                long deadline = System.currentTimeMillis() + 1500L;
                while (core.isV2rayCoreRunning() && !coreStopping
                        && System.currentTimeMillis() < deadline) {
                    try {
                        Thread.sleep(50L);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            if (coreStopping || core.isV2rayCoreRunning()) {
                lastError = "core still busy from a previous attempt";
                Log.e(TAG, lastError);
                return false;
            }

            closeTun();
            ParcelFileDescriptor descriptor = establish(config);
            if (descriptor == null) {
                lastError = "VPN interface not established (permission missing?)";
                Log.e(TAG, lastError);
                return false;
            }

            synchronized (tunLock) {
                if (!isCurrent(myAttempt, requestAttempt, requestGeneration)) {
                    closeQuietly(descriptor);
                    return false;
                }
                tun = descriptor;
            }

            // The TUN descriptor is not an outbound socket; protect() remains
            // responsible for every core-owned socket through V2rayServicesListener.
            boolean started;
            try {
                beginNative("startCore");
                started = core.startCore(config, descriptor.getFd());
            } catch (Throwable error) {
                Log.e(TAG, "startCore threw", error);
                lastError = "startCore: " + error.getMessage();
                started = false;
            } finally {
                endNative();
            }

            if (!isCurrent(myAttempt, requestAttempt, requestGeneration)) {
                boolean stopped = stopCoreNow();
                if (stopped) closeTun();
                return false;
            }
            if (!started) {
                lastError = "core startCore returned false";
                boolean stopped = stopCoreNow();
                if (stopped) closeTun();
            }
            return started;
        } finally {
            coreLock.unlock();
            inFlight.decrementAndGet();
        }
    }

    /** Schedule the next watchdog tick (single-shot; each tick reschedules). */
    private void startWatchdog(int delaySec) {
        final int requestAttempt = activeAttemptId;
        final long requestGeneration = activeRequestGeneration;
        scheduleTask(() -> checkOnce(requestAttempt, requestGeneration), delaySec);
    }

    /** جدید: schedules one task on the single shared scheduler, replacing any pending tick. */
    private void scheduleTask(Runnable task, int delaySec) {
        synchronized (schedulerLock) {
            if (serviceDestroyed || stopping) return;

            ScheduledFuture<?> previous = watchdogTask;
            watchdogTask = null;
            if (previous != null) previous.cancel(false);

            ScheduledExecutorService executor = scheduler;
            if (executor == null || executor.isShutdown()) {
                executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
                    Thread thread = new Thread(runnable, "KingVpnWatchdog");
                    thread.setDaemon(true);
                    return thread;
                });
                scheduler = executor;
            }
            try {
                watchdogTask = executor.schedule(
                        task, Math.max(1, delaySec), TimeUnit.SECONDS);
            } catch (java.util.concurrent.RejectedExecutionException rejected) {
                Log.w(TAG, "watchdog scheduler rejected a task during shutdown", rejected);
            }
        }
    }

    private void stopWatchdog() {
        synchronized (schedulerLock) {
            ScheduledFuture<?> pending = watchdogTask;
            watchdogTask = null;
            if (pending != null) pending.cancel(false);
        }
    }

    /**
     * WATCHDOG SELF-KILL FIX:
     * The old code returned early when `starting` was true without rescheduling,
     * so if a bringUp() call lasted longer than CHECK_EVERY_SEC (30 s), the
     * watchdog stopped permanently. Now we always reschedule, even when we skip
     * the actual probe.
     */
    private void checkOnce(int requestAttempt, long requestGeneration) {
        final int probeAttempt;
        final Srv probeServer;
        synchronized (lock) {
            if (!active || !isRequestCurrent(requestAttempt, requestGeneration)) return;
            if (isStarting()) {
                rescheduleNormal();
                return;
            }
            if (servers.isEmpty() || currentIdx < 0 || currentIdx >= servers.size()) {
                rescheduleNormal();
                return;
            }
            probeAttempt = attemptSeq.get();
            probeServer = servers.get(currentIdx);
        }

        V2rayCoreManager core = V2rayCoreManager.getInstance();
        final boolean coreUp;
        try {
            coreUp = core.isV2rayCoreRunning();
        } catch (Throwable stateError) {
            Log.e(TAG, "watchdog could not read core state; retaining current tunnel", stateError);
            synchronized (lock) {
                if (active && isRequestCurrent(requestAttempt, requestGeneration)) {
                    rescheduleNormal();
                }
            }
            return;
        }

        ProbeResult result = coreUp ? probeResult() : ProbeResult.HARD_FAIL;
        final int nextIndex;
        synchronized (lock) {
            if (!active || !isRequestCurrent(requestAttempt, requestGeneration)) return;
            if (probeAttempt != attemptSeq.get() || servers.isEmpty()
                    || currentIdx < 0 || currentIdx >= servers.size()
                    || servers.get(currentIdx) != probeServer) {
                rescheduleNormal();
                return;
            }
            if (isStarting()) {
                rescheduleNormal();
                return;
            }

            if (result == ProbeResult.OK) {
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
            if (coreUp && result == ProbeResult.SOFT_FAIL) {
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
                if (!coreUp) retryWholeListLater();
                else rescheduleNormal();
                return;
            }
            nextIndex = (currentIdx + 1) % servers.size();
            Log.w(TAG, "switching to next server");
        }

        // A failover can wait for native startup. Do not hold the server lock while it
        // runs: stop requests, recovery persistence and the watchdog must stay responsive.
        boolean connected = connectFrom(nextIndex, requestAttempt, requestGeneration);
        synchronized (lock) {
            if (!isRequestCurrent(requestAttempt, requestGeneration)) return;
            if (connected) {
                if (!saveStateDurably()) {
                    Log.e(TAG, "could not durably persist server index after watchdog failover");
                }
                rescheduleNormal();
            } else {
                Log.e(TAG, "all servers failed this round");
                retryWholeListLater();
            }
        }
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
        final int retryAttempt = activeAttemptId;
        final long retryGeneration = activeRequestGeneration;
        scheduleTask(() -> retryWholeListNow(retryAttempt, retryGeneration), delay);
    }

    private void retryWholeListNow(int retryAttempt, long retryGeneration) {
        synchronized (lock) {
            if (!isRequestCurrent(retryAttempt, retryGeneration)) return;
            retryWaiting = false;
            if (servers.isEmpty()) return;
            Log.i(TAG, "retrying full server list after backoff");
        }

        boolean connected = connectFrom(0, retryAttempt, retryGeneration);
        synchronized (lock) {
            if (!isRequestCurrent(retryAttempt, retryGeneration)) return;
            if (connected) {
                if (!saveStateDurably()) {
                    Log.e(TAG, "could not durably persist server index after full-list retry");
                }
                rescheduleNormal();
            } else {
                retryWholeListLater();
            }
        }
    }

    private ProbeResult probeResult() {
        ProbeResult worst = ProbeResult.HARD_FAIL;
        RoutingProfile profile = routingProfile;
        String[] urls = profile.national ? DOMESTIC_PROBE_URLS : INTERNATIONAL_PROBE_URLS;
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
        try {
            Builder b = new Builder();
            b.setSession(cfg.REMARK.isEmpty() ? "King VPN" : cfg.REMARK);
            b.setMtu(MTU);
            b.addAddress("26.26.26.1", 30);
            try {
                b.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 126);
                b.addRoute("::", 0);
            } catch (Exception e) {
                // Do not establish an IPv4-only tunnel after the IPv6 address was
                // partially accepted: that can leave IPv6 outside the VPN.
                // Fail closed so the caller reports a connection failure instead
                // of presenting a connected state with an incomplete IP-family route.
                throw new IllegalStateException(
                        "IPv6 VPN address/route setup failed; refusing possible IPv6 leak", e);
            }
            b.addRoute("0.0.0.0", 0);

            // Apply the same user-selected app exclusions as the plugin-managed path.
            // Keep King VPN itself in the tunnel; only core sockets are exempted via protect().
            final List<String> excludedApps = routingProfile.bypassApps;
            int appliedExclusions = 0;
            int staleExclusions = 0;
            for (String packageName : excludedApps) {
                if (packageName.equals(getPackageName())) continue;
                try {
                    b.addDisallowedApplication(packageName);
                    appliedExclusions++;
                } catch (android.content.pm.PackageManager.NameNotFoundException missingPackage) {
                    // An app may have been uninstalled since the preference was saved.
                    // Ignore only that stale entry; malformed names are rejected earlier.
                    staleExclusions++;
                }
            }
            if (staleExclusions > 0) {
                Log.w(TAG, "Skipped " + staleExclusions
                        + " uninstalled package(s) in the app-routing profile");
            }
            Log.i(TAG, "Applied " + appliedExclusions + " VPN app exclusion(s)");

            // FIX #49: the app is NOT excluded from the tunnel. Its own requests (e.g. the ASN
            // lookup in nat_ultra.dart, which uses DIRECT) must go through the VPN, otherwise they
            // show the real IP. Only the core's outbound sockets are exempt, via protect() in onProtect.
            return b.establish();
        } catch (Exception e) {
            Log.e(TAG, "establish failed", e);
            lastError = "establish failed: " + e.getMessage();
            return null;
        }
    }

    /** جدید: wires libv2ray exactly once per process. */
    private void wireCoreOnce() {
        synchronized (KingVpnService.class) {
            V2rayCoreManager core = V2rayCoreManager.getInstance();
            if (!coreWired) {
                core.setUpListener(this);
                coreWired = true;
            } else {
                // A sticky service recreation creates a new Service instance. Rebind
                // the listener reference, but never rebuild the process-wide controller.
                core.v2rayServicesListener = this;
            }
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
        final int stopGeneration;
        synchronized (lifecycleLock) {
            stopGeneration = requestedStopGeneration;
            if ((instance != null && instance != this)
                    || attemptSeq.get() != stopGeneration || !stopping || !userStopped) {
                Log.i(TAG, "obsolete stop cleanup skipped before touching the core");
                return;
            }
        }

        synchronized (lock) {
            active = false;
            retryWaiting = false;
            stopWatchdog();
        }

        boolean locked = false;
        boolean stopped = false;
        try {
            locked = coreLock.tryLock(STOP_LOCK_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }

        if (locked) {
            try {
                stopped = stopCoreNow();
                if (stopped) closeTun();
            } catch (Throwable error) {
                Log.e(TAG, "stopEverything core stop failed", error);
            } finally {
                coreLock.unlock();
            }
        } else {
            Log.w(TAG, "core busy in a previous attempt; shutdown verification is deferred");
        }

        if (!stopped) {
            lastError = "VPN core shutdown is not yet verified; retaining a safe stop latch";
            if (!serviceDestroyed) updateNotification("در حال توقف امن اتصال…");
            scheduleStopVerification(stopGeneration);
            emit("FAILED", lastError, -1);
            return;
        }

        finalizeStop(stopGeneration);
    }

    /** Final service teardown is allowed only after the native core is verified stopped. */
    private void finalizeStop(int stopGeneration) {
        boolean finalized = false;
        synchronized (KingVpnService.class) {
            synchronized (lock) {
                synchronized (lifecycleLock) {
                    if ((instance != null && instance != this)
                            || attemptSeq.get() != stopGeneration
                            || requestedStopGeneration != stopGeneration
                            || !stopping || !userStopped) {
                        Log.i(TAG, "stop finalization superseded by a newer lifecycle request");
                        return;
                    }
                    if (!clearStateDurably()) {
                        Log.e(TAG, "could not durably clear saved VPN state during stop");
                    }
                    servers.clear();
                    try {
                        stopForeground(true);
                    } catch (Throwable ignored) {
                    }
                    stopSelfResult(latestStartId);
                    stopping = false;
                    finalized = true;
                }
            }
        }
        if (finalized) emit("STOPPED", "", -1);
    }

    /**
     * If stopCore returns while the core still reports running (or its state cannot
     * be queried), verify again. A new Start invalidates this generation.
     */
    private void scheduleStopVerification(final int stopGeneration) {
        if (forcedStopGeneration.getAndSet(stopGeneration) == stopGeneration) return;
        Thread verifier = new Thread(() -> {
            try {
                Thread.sleep(STOP_CORE_WAIT_MS * 2L + 2000L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }

            boolean locked = false;
            try {
                locked = coreLock.tryLock(STOP_LOCK_WAIT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }

            if (!locked) {
                synchronized (KingVpnService.class) {
                    synchronized (lifecycleLock) {
                        if ((instance == null || instance == this)
                                && attemptSeq.get() == stopGeneration
                                && requestedStopGeneration == stopGeneration && userStopped) {
                            persistUserStopMarker(true);
                            clearStateDurably();
                            Log.e(TAG, "core remained fenced after stop; terminating process to release TUN");
                            android.os.Process.killProcess(android.os.Process.myPid());
                        }
                    }
                }
                return;
            }

            boolean running;
            try {
                synchronized (lifecycleLock) {
                    if ((instance != null && instance != this)
                            || attemptSeq.get() != stopGeneration
                            || requestedStopGeneration != stopGeneration || !userStopped) return;
                }
                try {
                    running = V2rayCoreManager.getInstance().isV2rayCoreRunning();
                } catch (Throwable stateError) {
                    Log.e(TAG, "unable to verify native core after stop; forcing process exit", stateError);
                    running = true;
                }

                if (!running) closeTun();

                if (running) {
                    synchronized (KingVpnService.class) {
                        synchronized (lifecycleLock) {
                            if ((instance != null && instance != this)
                                    || attemptSeq.get() != stopGeneration
                                    || requestedStopGeneration != stopGeneration || !userStopped) return;
                            persistUserStopMarker(true);
                            clearStateDurably();
                            Log.e(TAG, "native core remained active after stop; terminating process to release TUN");
                            android.os.Process.killProcess(android.os.Process.myPid());
                        }
                    }
                }
            } finally {
                coreLock.unlock();
            }

            if (!running) finalizeStop(stopGeneration);
        }, "KingVpnStopVerify");
        verifier.setDaemon(true);
        verifier.start();
    }

    private void closeTun() {
        synchronized (tunLock) {
            closeQuietly(tun);
            tun = null;
        }
    }

    /** Persist the complete pending server list before enabling sticky recovery. */
    private boolean saveStateDurably() {
        // Serialize the snapshot and its durable write with every mutation of the
        // in-memory server list. Releasing this lock between snapshot and commit lets
        // a delayed recovery writer overwrite a newer Start's persisted server list.
        synchronized (lock) {
            try {
                final List<Srv> snapshot = new ArrayList<>(servers);
                final int snapshotIndex = currentIdx;
                final RoutingProfile profile = routingProfile;
                final boolean snapshotNationalMode = profile.national;
                final List<String> snapshotBypassApplications =
                        new ArrayList<>(profile.bypassApps);
                if (snapshot.isEmpty()) return false;

                JSONArray arr = new JSONArray();
                for (Srv s : snapshot) {
                    JSONObject o = new JSONObject();
                    o.put("config", s.config);
                    o.put("remark", s.remark);
                    o.put("addr", s.addr);
                    o.put("port", s.port);
                    arr.put(o);
                }
                int safeIndex = Math.max(0, Math.min(snapshotIndex, snapshot.size() - 1));
                return getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                        .putString("list", arr.toString())
                        .putInt("idx", safeIndex)
                        .putBoolean("national", snapshotNationalMode)
                        .putString("blocked_apps",
                                new JSONArray(snapshotBypassApplications).toString())
                        .commit();
            } catch (Exception e) {
                Log.e(TAG, "saveStateDurably failed", e);
                return false;
            }
        }
    }

    private boolean loadState(int expectedAttempt, long expectedGeneration) {
        try {
            SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
            String raw = sp.getString("list", "");
            if (raw == null || raw.isEmpty()) return false;

            // Parse and validate into a temporary collection. Never partially mutate the
            // live server list when persisted JSON is truncated or contains bad entries.
            JSONArray arr = new JSONArray(raw);
            if (arr.length() == 0 || arr.length() > MAX_BACKUPS + 1) {
                Log.w(TAG, "saved VPN server list has an invalid entry count: " + arr.length());
                return false;
            }
            List<Srv> restored = new ArrayList<>(arr.length());
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                String config = o.optString("config", "");
                if (config == null || config.trim().isEmpty()) {
                    Log.w(TAG, "saved VPN server entry " + i + " has no config");
                    return false;
                }
                restored.add(new Srv(config, o.optString("remark"),
                        o.optString("addr"), o.optString("port")));
            }

            int restoredIndex = Math.max(0, Math.min(sp.getInt("idx", 0), restored.size() - 1));
            boolean restoredNationalMode = sp.getBoolean("national", false);
            String bypassRaw = sp.getString("blocked_apps", "[]");
            List<String> restoredBypassApplications = parseStoredPackageNames(bypassRaw);
            synchronized (lock) {
                synchronized (lifecycleLock) {
                    // A newer explicit Start may arrive while JSON is being parsed.
                    // Never let an old sticky restore overwrite its routing profile.
                    if (!isRequestCurrentLocked(expectedAttempt, expectedGeneration)) return false;
                    servers.clear();
                    servers.addAll(restored);
                    currentIdx = restoredIndex;
                    listExhaustedStreak = 0;
                    healthyStreak = 0;
                    RoutingProfile restoredProfile =
                            new RoutingProfile(restoredNationalMode, restoredBypassApplications);
                    routingProfile = restoredProfile;
                    nationalMode = restoredProfile.national;
                    bypassApplications = restoredProfile.bypassApps;
                }
            }
            return true;
        } catch (Exception e) {
            Log.w(TAG, "loadState failed; saved state was not applied", e);
            return false;
        }
    }

    private void clearState() {
        try {
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().clear().apply();
        } catch (Exception ignored) {
        }
    }

    /** Synchronous invalidation used before refusing a sticky recovery. */
    private boolean clearStateDurably() {
        try {
            return getSharedPreferences(PREFS, MODE_PRIVATE).edit().clear().commit();
        } catch (Exception e) {
            Log.e(TAG, "could not durably clear saved VPN recovery state", e);
            return false;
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

    /**
     * Validates app package names before they reach Android's VPN Builder.
     * A bounded list protects Binder transactions and persisted state from abuse.
     */
    private List<String> sanitizePackageNames(ArrayList<String> raw) {
        LinkedHashSet<String> unique = new LinkedHashSet<>();
        if (raw == null) return new ArrayList<>();
        if (raw.size() > 1000) {
            throw new IllegalArgumentException("too many selected applications");
        }
        for (String value : raw) {
            if (value == null) {
                throw new IllegalArgumentException("null package name");
            }
            String packageName = value.trim();
            if (!packageName.matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")) {
                throw new IllegalArgumentException("malformed package name");
            }
            if (!packageName.equals(getPackageName())) unique.add(packageName);
        }
        return new ArrayList<>(unique);
    }

    private static List<String> parseStoredPackageNames(String raw) throws Exception {
        if (raw == null || raw.trim().isEmpty()) return new ArrayList<>();
        JSONArray array = new JSONArray(raw);
        if (array.length() > 1000) {
            throw new IllegalArgumentException("stored app-routing profile is too large");
        }
        LinkedHashSet<String> unique = new LinkedHashSet<>();
        for (int i = 0; i < array.length(); i++) {
            String packageName = array.optString(i, "").trim();
            if (!packageName.matches("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")) {
                throw new IllegalArgumentException("stored app-routing profile contains a malformed package");
            }
            unique.add(packageName);
        }
        return new ArrayList<>(unique);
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
        // Another VPN took over or Android revoked our VPN consent. Persist the revocation
        // before async cleanup so a sticky restart cannot resurrect a tunnel without consent.
        // Fence any in-flight start before writing the durable stop marker. If the
        // marker were written first, a racing start worker could clear it after its
        // config commit and briefly re-enable sticky recovery after VPN revocation.
        requestStopAndPersist("VPN revocation");
        submit(this::stopEverything);
    }

    @Override
    public void onDestroy() {
        serviceDestroyed = true;
        synchronized (KingVpnService.class) {
            if (instance == this) instance = null;
        }

        synchronized (schedulerLock) {
            ScheduledFuture<?> pending = watchdogTask;
            watchdogTask = null;
            if (pending != null) pending.cancel(false);
            ScheduledExecutorService executor = scheduler;
            scheduler = null;
            if (executor != null) executor.shutdownNow();
        }

        // Persist stop intent before detaching the worker. A sticky restart must
        // never revive the previous tunnel after service destruction.
        requestStopAndPersist("service destroy");

        boolean fallbackStop = false;
        synchronized (workerLock) {
            ExecutorService executor = worker;
            worker = null;
            if (executor != null) {
                try {
                    executor.execute(this::stopEverything);
                } catch (java.util.concurrent.RejectedExecutionException rejected) {
                    Log.w(TAG, "worker rejected final cleanup; using fallback", rejected);
                    fallbackStop = true;
                } finally {
                    executor.shutdown();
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
