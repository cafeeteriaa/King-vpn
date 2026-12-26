package com.kingvpn.king_vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.StatFs;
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
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;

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
    public static final String EXTRA_CORE_ID = "coreId";
    public static final String EXTRA_SOURCE_KIND = "sourceKind";
    public static final String EXTRA_SOURCE_ID = "sourceId";
    /** JSON array: [{"config":"...","remark":"...","addr":"...","port":"..."}, ...] */
    public static final String EXTRA_BACKUPS = "backups";

    private static final int NOTIF_ID = 42;
    /** جدید: notification id used by the plugin (V2rayCoreManager.NOTIFICATION_ID). */
    private static final int PLUGIN_NOTIF_ID = 1;
    private static final String CHANNEL_ID = "king_vpn";
    private static final int MTU = 1500;

    /** Same local HTTP port that the Dart side configures for the core (httpProxyPort). */
    private static final int LOCAL_HTTP_PORT = 10809;
    private static final int CHECK_EVERY_SEC = 30;
    private static final int CHECK_TIMEOUT_MS = 8000;
    private static final int STARTUP_PROBE_TIMEOUT_MS = 2500;
    /** Soft failures in a row before we switch servers. */
    private static final int FAILS_BEFORE_SWITCH = 2;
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
    /** The selected core adapter; Android VPN/TUN ownership stays in this service. */
    private final KingCoreAdapterRegistry coreRegistry = new KingCoreAdapterRegistry();
    private final KingXrayCoreAdapter xrayCore = new KingXrayCoreAdapter(this, this);
    // Shadow-only resource owner: ingestion and diagnostics never alter the legacy live ordering.
    private KingSelectionOwner selectionOwner = new KingSelectionOwner(false);
    private KingSecureRegistryStore selectionStore;
    private volatile String selectionStoreStatus = "NOT_OPENED";
    private volatile KingSelectionOwner.IngestResult selectionIngestResult =
            new KingSelectionOwner.IngestResult(0, 0, 0, new ArrayList<String>());
    private final KingAmneziaWgCoreAdapter amneziaWgCore = new KingAmneziaWgCoreAdapter(this);
    private final KingLeafCoreAdapter leafCore = new KingLeafCoreAdapter(this);
    private final KingSingBoxCoreRuntime singBoxRuntime = new KingSingBoxCoreRuntime(this);
    private final KingSingBoxCoreAdapter singBoxCore = new KingSingBoxCoreAdapter("sing_box", singBoxRuntime);
    private final KingSingBoxCoreAdapter singBoxHyphenAliasCore = new KingSingBoxCoreAdapter("sing-box", singBoxRuntime);
    private final KingSingBoxCoreAdapter hysteria2Core = new KingSingBoxCoreAdapter("hysteria2", singBoxRuntime);
    private final KingSingBoxCoreAdapter shadowsocksCore = new KingSingBoxCoreAdapter("shadowsocks", singBoxRuntime);
    private final KingSingBoxCoreAdapter wireGuardCore = new KingSingBoxCoreAdapter("wireguard", singBoxRuntime);
    private volatile KingCoreAdapter activeCore = registerXrayCore();

    private KingCoreAdapter registerXrayCore() {
        coreRegistry.register(xrayCore);
        coreRegistry.register(amneziaWgCore);
        coreRegistry.register(leafCore);
        coreRegistry.register(singBoxCore);
        coreRegistry.register(singBoxHyphenAliasCore);
        coreRegistry.register(hysteria2Core);
        coreRegistry.register(shadowsocksCore);
        coreRegistry.register(wireGuardCore);
        return coreRegistry.require("xray");
    }
    // جدید: ONE scheduler for the whole service (was a new executor per tick, never closed)
    private volatile ScheduledExecutorService scheduler = null;
    /** Serializes creation and task submission for the one service scheduler. */
    private final Object schedulerLock = new Object();
    // جدید: the pending watchdog tick; cancelled when replaced
    private volatile ScheduledFuture<?> watchdogTask = null;
    /** Default-network observer is lifecycle-bound and only accelerates the existing watchdog. */
    private volatile ConnectivityManager networkManager = null;
    private volatile ConnectivityManager.NetworkCallback networkCallback = null;
    private final AtomicBoolean networkCheckPending = new AtomicBoolean(false);
    /** Attempt id of the start that is currently active; sent with every status message. */
    private volatile int activeAttemptId = 0;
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
    /** Owner of TUN-release retries after an unverified native stop (KingTunReleaseRetry). */
    private final KingTunReleaseRetry tunRetry = new KingTunReleaseRetry(HUNG_NATIVE_MS);
    /** The single scheduled retry. Replaced, never duplicated. */
    private volatile ScheduledFuture<?> tunRetryTask = null;
    /** Monotonic identity for scheduled retry tasks; stale runners cannot clear newer futures. */
    private volatile long tunRetryScheduleSeq = 0L;
    /** Set in onDestroy; no new scheduler is created after it. */
    private volatile boolean serviceDestroyed = false;
    /**
     * Process-scoped ownership facts for the TUN and the native core. The native core is one
     * per process, not per Service object, so these facts cannot live in this object alone.
     * See KingTunGenerationLedger for the model.
     */
    private static final KingTunGenerationLedger LEDGER = new KingTunGenerationLedger();
    /** This Service object's generation in LEDGER. Retries, callbacks and releases carry it. */
    private final long generation = LEDGER.open();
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

    /** Process telemetry sampled by the existing VPN watchdog; invalid values remain -1. */
    private final KingProcessTelemetry processTelemetry = new KingProcessTelemetry();
    private volatile KingProcessTelemetry.Snapshot latestResourceSnapshot =
            KingProcessTelemetry.Snapshot.empty();

    private void sampleProcessResources() {
        long ticksPerSecond;
        try {
            ticksPerSecond = android.system.Os.sysconf(android.system.OsConstants._SC_CLK_TCK);
        } catch (Throwable unavailable) {
            ticksPerSecond = -1L;
        }
        processTelemetry.sample(
                KingAndroidProcReader.INSTANCE, android.os.SystemClock.elapsedRealtime(), ticksPerSecond);
        // Publish the current synchronized latest value, not this caller's possibly stale return.
        latestResourceSnapshot = processTelemetry.latest();
    }

    /** Opens the encrypted Xray resource store; failures never enable plaintext persistence. */
    private void openSelectionStore() {
        try {
            java.io.File directory = getNoBackupFilesDir();
            if (directory == null) throw new java.io.IOException("no-backup storage unavailable");
            java.io.File encrypted = new java.io.File(directory, "king-xray-resources.enc");
            java.io.File migrationState = new java.io.File(directory, "king-xray-resources.migration");
            java.io.File legacy = new java.io.File(directory, "king-xray-resources.legacy");
            KingSecureRegistryStore opened = KingSecureRegistryStore.open(
                    encrypted, migrationState, legacy,
                    new KingAndroidKeystoreProvider(), new java.security.SecureRandom());
            selectionStore = opened;
            selectionStoreStatus = opened.status().name();
            KingResourceRegistry registry = opened.registry();
            if (registry != null) {
                selectionOwner = new KingSelectionOwner(registry, new KingEvidenceRepository(), false);
            }
        } catch (RuntimeException failure) {
            selectionStoreStatus = "OPEN_FAILED";
            Log.w(TAG, "encrypted Xray resource store unavailable; shadow persistence disabled", failure);
        }
    }

    /**
     * Registers the incoming start list in the unified resource owner as a shadow operation.
     * This deliberately does not call choose(), verify(), or mutate the legacy failover order.
     */
    private void ingestSelectionShadow(Srv first, List<Srv> backups) {
        try {
            JSONArray payload = new JSONArray();
            appendSelectionResource(payload, first);
            if (backups != null) {
                for (Srv backup : backups) appendSelectionResource(payload, backup);
            }
            selectionIngestResult = selectionOwner.ingest(payload.toString(), first.coreId,
                    android.os.SystemClock.elapsedRealtime());
            KingSecureRegistryStore store = selectionStore;
            if (store != null && selectionIngestResult.rejected == 0
                    && (store.status() == KingSecureRegistryStore.Status.EMPTY
                    || store.status() == KingSecureRegistryStore.Status.READY)) {
                store.save();
                selectionStoreStatus = store.status().name();
            }
        } catch (Exception failure) {
            if (selectionStore != null) selectionStoreStatus = "INGEST_OR_SAVE_FAILED";
            Log.w(TAG, "selection shadow ingestion failed; legacy order remains authoritative", failure);
        }
    }

    private static void appendSelectionResource(JSONArray payload, Srv server) {
        if (server == null) return;
        try {
            JSONObject item = new JSONObject();
            item.put("config", server.config);
            item.put("coreId", server.coreId);
            item.put("sourceKind", server.sourceKind);
            item.put("sourceId", server.sourceId);
            payload.put(item);
        } catch (org.json.JSONException invalid) {
            throw new IllegalArgumentException("unable to encode selection resource", invalid);
        }
    }

    private Map<String, Object> selectionShadowSnapshot() {
        Map<String, Object> out = new LinkedHashMap<>();
        KingSelectionOwner.IngestResult ingest = selectionIngestResult;
        out.put("enabled", selectionOwner.isEnabled());
        out.put("decisionPath", false);
        out.put("storeStatus", selectionStoreStatus);
        KingSecureRegistryStore store = selectionStore;
        out.put("storeReason", store == null ? null : store.reason());
        out.put("skippedStoredRecords", store == null ? 0 : store.skipped());
        out.put("encryptedStoreAvailable", selectionStore != null
                && (selectionStore.status() == KingSecureRegistryStore.Status.READY
                || selectionStore.status() == KingSecureRegistryStore.Status.EMPTY));
        out.put("persisted", selectionStore != null
                && selectionStore.status() == KingSecureRegistryStore.Status.READY);
        out.put("accepted", ingest.accepted);
        out.put("merged", ingest.merged);
        out.put("rejected", ingest.rejected);
        Map<String, Object> folders = new LinkedHashMap<>();
        long observedAtMs = android.os.SystemClock.elapsedRealtime();
        Map<KingResourceRegistry.Kind, KingResourceRegistry.FolderStats> health =
                selectionOwner.folderHealth("xray", observedAtMs);
        for (KingResourceRegistry.Kind kind : KingResourceRegistry.Kind.values()) {
            KingResourceRegistry.FolderStats stats = health.get(kind);
            if (stats == null) continue;
            Map<String, Object> counts = new LinkedHashMap<>();
            counts.put("total", stats.total);
            counts.put("selectable", stats.selectable);
            counts.put("verified", stats.verified);
            counts.put("unverified", stats.unverified);
            counts.put("failed", stats.failed);
            counts.put("expired", stats.expired);
            counts.put("discovered", stats.discovered);
            counts.put("pendingVerification", stats.pendingVerification);
            counts.put("degraded", stats.degraded);
            counts.put("temporarilyFailed", stats.temporarilyFailed);
            counts.put("recoveryPending", stats.recoveryPending);
            folders.put(kind.name(), counts);
        }
        out.put("observedAtMs", observedAtMs);
        out.put("folders", folders);
        return out;
    }

    /** Snapshot for diagnostics; values are -1 when the OS did not provide valid evidence. */
    public Map<String, Object> getResourceSnapshot() {
        // A foreground diagnostics request gets a fresh procfs sample; the periodic watchdog
        // remains an independent sampler and keeps its existing schedule.
        sampleProcessResources();
        KingProcessTelemetry.Snapshot s = latestResourceSnapshot;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", s.observedAtMs > 0L);
        out.put("observedAtMs", s.observedAtMs);
        out.put("cpuPercent", s.cpuPercent);
        out.put("cpuValid", s.cpuPercent >= 0.0);
        out.put("cpuIntervalMs", s.cpuIntervalMs);
        out.put("cpuIntervalValid", s.cpuIntervalMs > 0L);
        out.put("rssKb", s.rssKb);
        // Compatibility alias for the existing RAM telemetry vocabulary; same procfs evidence.
        out.put("ramRssKb", s.rssKb);
        out.put("rssValid", s.rssKb >= 0L);
        out.put("ramRssValid", s.rssKb >= 0L);
        out.put("virtualSizeKb", s.virtualSizeKb);
        out.put("virtualSizeValid", s.virtualSizeKb >= 0L);
        out.put("peakRssKb", s.peakRssKb);
        out.put("peakRssValid", s.peakRssKb >= 0L);
        out.put("swapKb", s.swapKb);
        out.put("swapValid", s.swapKb >= 0L);
        out.put("threadCount", s.threadCount);
        out.put("threadValid", s.threadCount >= 0L);
        out.put("openFdCount", s.openFdCount);
        out.put("openFdValid", s.openFdCount >= 0L);
        out.put("socketFdCount", s.socketFdCount);
        out.put("socketFdValid", s.socketFdCount >= 0L);
        long storageTotalBytes = KingProcStats.INVALID;
        long storageAvailableBytes = KingProcStats.INVALID;
        try {
            StatFs storage = new StatFs(getFilesDir().getAbsolutePath());
            storageTotalBytes = storage.getTotalBytes();
            storageAvailableBytes = storage.getAvailableBytes();
        } catch (RuntimeException | LinkageError unavailable) {
            // Storage telemetry is diagnostic only; unavailable must not affect VPN startup.
        }
        out.put("appStorageTotalBytes", storageTotalBytes);
        out.put("appStorageAvailableBytes", storageAvailableBytes);
        out.put("appStorageValid", storageTotalBytes >= 0L && storageAvailableBytes >= 0L);
        long nativeHeapAllocatedBytes = KingProcStats.INVALID;
        long nativeHeapSizeBytes = KingProcStats.INVALID;
        long nativeHeapFreeBytes = KingProcStats.INVALID;
        try {
            nativeHeapAllocatedBytes = android.os.Debug.getNativeHeapAllocatedSize();
            nativeHeapSizeBytes = android.os.Debug.getNativeHeapSize();
            nativeHeapFreeBytes = android.os.Debug.getNativeHeapFreeSize();
        } catch (RuntimeException | LinkageError unavailable) {
            // Native heap diagnostics are optional and must never affect VPN lifecycle.
        }
        out.put("nativeHeapAllocatedBytes", nativeHeapAllocatedBytes);
        out.put("nativeHeapSizeBytes", nativeHeapSizeBytes);
        out.put("nativeHeapFreeBytes", nativeHeapFreeBytes);
        out.put("nativeHeapValid", nativeHeapAllocatedBytes >= 0L
                && nativeHeapSizeBytes >= 0L && nativeHeapFreeBytes >= 0L);
        // Xray runtime evidence is separate from process-wide procfs counters. It is
        // diagnostic-only and never changes startup, selection, or recovery decisions.
        out.put("xrayRuntime", xrayCore.runtimeSnapshot());
        out.put("selectionShadow", selectionShadowSnapshot());
        out.put("tunOwnership", LEDGER.snapshot(generation));
        out.put("tunReleaseRetry", tunRetry.snapshot(android.os.SystemClock.elapsedRealtime()));
        return out;
    }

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
        requestStop();
        submit(this::stopEverything);
    }

    private static class Srv {
        final String config, remark, addr, port, coreId, sourceKind, sourceId;

        Srv(String config, String remark, String addr, String port) {
            this(config, remark, addr, port, "xray");
        }

        Srv(String config, String remark, String addr, String port, String coreId) {
            this(config, remark, addr, port, coreId, "ONLINE", "legacy-service");
        }

        Srv(String config, String remark, String addr, String port, String coreId,
            String sourceKind, String sourceId) {
            this.config = config;
            this.remark = remark;
            this.addr = addr;
            this.port = port;
            this.coreId = KingCoreIds.normalize(coreId);
            this.sourceKind = sourceKind == null || sourceKind.trim().isEmpty()
                    ? "ONLINE" : sourceKind.trim().toUpperCase(Locale.ROOT);
            this.sourceId = sourceId == null ? "legacy-service" : sourceId;
        }

        String scoreKey() {
            return addr + ":" + port;
        }
    }

    private enum ProbeResult { OK, SOFT_FAIL, HARD_FAIL }

    @Override
    public void onCreate() {
        super.onCreate();
        openSelectionStore();
        worker = Executors.newSingleThreadExecutor();
        instance = this; // جدید
        wireCoreOnce(); // جدید: was setUpListener() on every start
        registerNetworkCallback();
    }

    /** Register a default-network observer on API 24+; older devices retain periodic watchdog checks. */
    private void registerNetworkCallback() {
        if (Build.VERSION.SDK_INT < 24 || serviceDestroyed) return;
        try {
            ConnectivityManager manager =
                    (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (manager == null) return;
            ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    queueNetworkHealthCheck("default network available");
                }

                @Override public void onLost(Network network) {
                    queueNetworkHealthCheck("default network lost");
                }
            };
            manager.registerDefaultNetworkCallback(callback);
            networkManager = manager;
            networkCallback = callback;
        } catch (RuntimeException e) {
            // Callback support is an acceleration only; periodic watchdog remains the fallback.
            Log.w(TAG, "default-network callback unavailable; periodic watchdog remains active", e);
        }
    }

    /** Coalesce callback bursts and run the existing health/failover path on the shared scheduler. */
    private void queueNetworkHealthCheck(String reason) {
        if (serviceDestroyed || stopping || !active) return;
        if (!networkCheckPending.compareAndSet(false, true)) return;
        try {
            scheduleTask(() -> {
                try {
                    if (!serviceDestroyed && !stopping && active) {
                        Log.i(TAG, "network change: " + reason + "; running health check");
                        checkOnce();
                    }
                } finally {
                    networkCheckPending.set(false);
                }
            }, 0);
        } catch (RuntimeException e) {
            networkCheckPending.set(false);
            Log.w(TAG, "network-change health check could not be scheduled", e);
        }
    }

    /** Unregister before service teardown so callbacks cannot revive the watchdog. */
    private void unregisterNetworkCallback() {
        ConnectivityManager manager = networkManager;
        ConnectivityManager.NetworkCallback callback = networkCallback;
        networkManager = null;
        networkCallback = null;
        if (manager == null || callback == null) return;
        try {
            manager.unregisterNetworkCallback(callback);
        } catch (RuntimeException e) {
            Log.w(TAG, "default-network callback unregister failed", e);
        }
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
            // No Dart attempt is waiting for it, so its status uses attempt 0 (accepted by all).
            activeAttemptId = 0;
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
                orEmpty(intent.getStringExtra(EXTRA_PORT)),
                orEmpty(intent.getStringExtra(EXTRA_CORE_ID)),
                orEmpty(intent.getStringExtra(EXTRA_SOURCE_KIND)).isEmpty()
                        ? "ONLINE" : intent.getStringExtra(EXTRA_SOURCE_KIND),
                orEmpty(intent.getStringExtra(EXTRA_SOURCE_ID)).isEmpty()
                        ? "start-payload" : intent.getStringExtra(EXTRA_SOURCE_ID));
        List<Srv> backups = parseBackups(intent.getStringExtra(EXTRA_BACKUPS), first.coreId);
        List<Srv> rawBackups = new ArrayList<>(backups); // shadow only: the order before the live sort
        sortByScoreDesc(backups);
        shadowFailoverCompare(first, rawBackups, backups);
        nationalMode = intent.getBooleanExtra(EXTRA_NATIONAL, false);
        activeAttemptId = intent.getIntExtra(EXTRA_ATTEMPT, 0);
        userStopped = false;

        if (!startForegroundSafe(first.remark)) {
            lastError = "Unable to enter foreground mode; VPN startup was refused";
            Log.e(TAG, lastError);
            emit("FAILED", lastError, activeAttemptId);
            requestStop();
            submit(this::stopEverything);
            return START_NOT_STICKY;
        }
        final int attempt = activeAttemptId; // مشکل ۹: شناسه‌ی همین شروع، نه فیلد سراسری بعدی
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
    private void runFallback(Runnable r) {
        Thread t = new Thread(r, "KingVpnService-fallback");
        t.setDaemon(true);
        t.start();
    }

    /** Worker side of ACTION_START: builds the list and connects. */
    private void startFlow(Srv first, List<Srv> backups, int attempt) {
        ingestSelectionShadow(first, backups);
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
            // Keep every distinct (config, core) target. A fixed backup-count cap silently
            // discarded valid failover paths; the set removes duplicates without quadratic scans.
            java.util.Set<String> seenTargets = new java.util.HashSet<>();
            seenTargets.add(first.config + "\u0000" + first.coreId);
            for (Srv b : backups) {
                String targetKey = b.config + "\u0000" + b.coreId;
                if (seenTargets.add(targetKey)) servers.add(b);
            }
            currentIdx = 0; // جدید: new list starts at 0; a stale index from the last session was saved before
            fails = 0;      // جدید
            saveState(); // persist the pending list first, so a restart mid-connect can resume it
            if (connectFrom(0)) {
                saveState();
                startWatchdog(CHECK_EVERY_SEC);
                emit("CONNECTED", "", attempt); // جدید
            } else {
                // connectFrom() keeps the per-server/per-core failure chain. Do not
                // erase the useful native adapter error with a generic final message.
                if (lastError == null || lastError.trim().isEmpty()) {
                    lastError = "no compatible server/core attempt could be started";
                }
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
            if (connectFrom(currentIdx)) {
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
        userStopped = true;
        stopping = true;
        active = false;
        retryWaiting = false;
        // Supersede whatever attempt is running. It can no longer act on the core.
        attemptSeq.incrementAndGet();
    }

    /** Try each server starting at [first]; the first one that comes up wins. */
    private boolean connectFrom(int first) {
        int n = servers.size();
        int failureCount = 0;
        String firstFailure = null;
        String lastFailure = null;
        for (int k = 0; k < n; k++) {
            if (stopping) return false; // جدید: a Stop stops the list walk at once; no next server starts
            int idx = (first + k) % n;
            Srv s = servers.get(idx);
            Log.i(TAG, "starting server " + idx + "/" + n + " " + s.remark
                    + " via core=" + s.coreId);
            if (bringUpWithTimeout(s)) {
                currentIdx = idx;
                fails = 0;
                healthyStreak = 0;
                active = true;
                startForegroundSafe(s.remark);
                cancelPluginNotification(); // جدید
                return true;
            }
            String reason = lastError == null || lastError.trim().isEmpty()
                    ? "startup failed without diagnostic" : lastError.trim();
            String detail = s.coreId + " [" + s.remark + "]: " + reason;
            if (firstFailure == null) firstFailure = detail;
            lastFailure = detail;
            failureCount++;
            Log.w(TAG, "server/core attempt failed: " + s.remark + " via "
                    + s.coreId + "; " + reason);
        }
        if (failureCount > 0 && !stopping) {
            lastError = "all " + failureCount + " of " + n + " server/core attempts failed; first="
                    + firstFailure + (failureCount > 1 ? "; last=" + lastFailure : "");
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
            long deadline = android.os.SystemClock.elapsedRealtime() + BRING_UP_TIMEOUT_MS;
            while (!done[0]) {
                if (stopping) break; // جدید: a Stop cancels this wait at once instead of up to 20 s
                long remaining = deadline - android.os.SystemClock.elapsedRealtime();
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
     *
     * Lock discipline: adapter queries (isRunning, lifecycleState) can wait on a native
     * call up to their deadline, so they never run while tunLock is held. Every caller
     * holds coreLock, so no other attempt can start or stop the core meanwhile; the
     * decision is re-checked under tunLock after each observation.
     */
    private boolean stopCoreNow() {
        KingCoreAdapter core = activeCore;
        if (LEDGER.nativeHeldByOther(generation)) {
            // The process-wide core belongs to a newer generation. This one must not stop it.
            lastError = "native core is held by another service generation";
            Log.e(TAG, lastError);
            return false;
        }
        synchronized (tunLock) {
            if (coreStopping) {
                closeTunAfterCoreStop = true;
                return false;
            }
        }
        final boolean running;
        try {
            running = core.isRunning();
        } catch (Throwable stateError) {
            synchronized (tunLock) {
                closeTunAfterCoreStop = true;
            }
            lastError = "could not read core state before stop";
            Log.e(TAG, lastError + "; retaining TUN", stateError);
            requestTunRelease(lastError);
            return false;
        }
        // UNCERTAIN means the native outcome is unverified: the TUN stays owned until a
        // verified stop clears it, even if a single state query reports "not running".
        // A lifecycle-query exception is also uncertainty, never evidence that the core stopped.
        boolean uncertain;
        try {
            uncertain = "UNCERTAIN".equals(core.lifecycleState());
        } catch (Throwable lifecycleError) {
            uncertain = true;
            synchronized (tunLock) {
                closeTunAfterCoreStop = true;
            }
            LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.UNCERTAIN);
            lastError = "could not read core lifecycle before stop";
            Log.e(TAG, lastError + "; retaining TUN until stop is verified", lifecycleError);
            requestTunRelease(lastError);
        }
        if (uncertain) LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.UNCERTAIN);
        else if (running) LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.RUNNING);
        synchronized (tunLock) {
            if (coreStopping) {
                closeTunAfterCoreStop = true;
                return false;
            }
            if (!running && !uncertain) {
                LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.STOPPED);
                if (closeTunAfterCoreStop) {
                    if (!releaseTunLocked()) return false;
                    closeTunAfterCoreStop = false;
                }
                return true;
            }
            coreStopping = true;
        }
        Thread t = new Thread(() -> {
            try {
                core.stop();
            } catch (Throwable ex) {
                Log.e(TAG, "stopCore failed", ex);
            } finally {
                endNative();
                final boolean stillRunning;
                try {
                    stillRunning = core.isRunning() || "UNCERTAIN".equals(core.lifecycleState());
                } catch (Throwable checkError) {
                    Log.e(TAG, "could not verify native core stop; retaining TUN", checkError);
                    requestTunRelease("could not verify native core stop");
                    synchronized (tunLock) {
                        coreStopping = false;
                        closeTunAfterCoreStop = true;
                    }
                    return;
                }
                // Record the verified stop BEFORE the core is unfenced, so a new start can never
                // race with a stop that is verified but not yet recorded.
                if (!stillRunning) LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.STOPPED);
                synchronized (tunLock) {
                    coreStopping = false;
                    if (!stillRunning && closeTunAfterCoreStop) {
                        if (releaseTunLocked()) closeTunAfterCoreStop = false;
                        else requestTunRelease("TUN release refused by ownership ledger");
                    } else if (stillRunning) {
                        // stopCore() may throw or return while the native process is alive.
                        // Keep both the descriptor and the deferred-close marker for retry.
                        closeTunAfterCoreStop = true;
                        Log.e(TAG, "native core remains running; retaining TUN until a verified stop");
                        requestTunRelease("native core remains running after stop");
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
        }
        final boolean stillRunning;
        try {
            stillRunning = core.isRunning() || "UNCERTAIN".equals(core.lifecycleState());
        } catch (Throwable stateError) {
            synchronized (tunLock) {
                closeTunAfterCoreStop = true;
            }
            lastError = "could not verify native core stop";
            Log.e(TAG, lastError + "; retaining TUN", stateError);
            requestTunRelease(lastError);
            return false;
        }
        synchronized (tunLock) {
            if (coreStopping) {
                closeTunAfterCoreStop = true;
                Log.w(TAG, "stopCore still running; TUN close deferred until native stop returns");
                return false;
            }
            if (stillRunning) {
                // stopCore() may throw or return while the native process is alive.
                closeTunAfterCoreStop = true;
                Log.e(TAG, "native core is still running after stop; TUN retained");
            requestTunRelease("native core still running after stop");
                return false;
            }
            LEDGER.reportNative(generation, KingTunGenerationLedger.NativeState.STOPPED);
            if (closeTunAfterCoreStop) {
                if (!releaseTunLocked()) return false;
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

            KingCoreAdapter core = coreRegistry.require(s.coreId);
            KingCoreAdapter previous = activeCore;
            if (previous != core && previous != null
                    && (previous.isRunning() || "UNCERTAIN".equals(previous.lifecycleState()))) {
                stopCoreNow();
                long switchDeadline = android.os.SystemClock.elapsedRealtime() + 1500L;
                while (previous.isRunning() && !coreStopping && android.os.SystemClock.elapsedRealtime() < switchDeadline) {
                    try { Thread.sleep(50); } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                if (coreStopping || previous.isRunning() || "UNCERTAIN".equals(previous.lifecycleState())) {
                    lastError = "previous core is still shutting down: " + previous.id();
                requestTunRelease(lastError);
                    return false;
                }
            }
            // Refresh before publishing the new owner: a failed refresh must not leave
            // activeCore pointing at a core that never started.
            if (core == xrayCore && !xrayCore.refreshListener()) {
                lastError = xrayCore.diagnostic();
                Log.e(TAG, lastError);
                return false;
            }
            activeCore = core;
            // An UNCERTAIN core is not idle: route it through stopCoreNow(), which asks the
            // adapter to verify the native stop before the TUN or the core is reused.
            if (core.isRunning() || "UNCERTAIN".equals(core.lifecycleState())) {
                stopCoreNow();
                // Poll briefly until the core reports stopped (its flag may lag the call).
                long until = android.os.SystemClock.elapsedRealtime() + 1500L;
                while (core.isRunning() && !coreStopping
                        && android.os.SystemClock.elapsedRealtime() < until) {
                    try { Thread.sleep(50); } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            // Refuse to start on a core that is still shutting down or still running.
            if (coreStopping || core.isRunning() || "UNCERTAIN".equals(core.lifecycleState())) {
                lastError = "core still busy from a previous attempt";
                Log.e(TAG, lastError);
                return false;
            }

            if (!closeTun()) {
                // The previous TUN is still owned: establishing a new one would orphan its fd.
                lastError = "previous TUN could not be released; not establishing a new one";
                Log.e(TAG, lastError);
                requestTunRelease(lastError);
                return false;
            }
            if (!isCurrent(myAttempt)) return false; // superseded by a stop: never open a new TUN
            KingTunGenerationLedger.Decision claim = LEDGER.claimTun(generation);
            if (claim != KingTunGenerationLedger.Decision.ALLOWED) {
                lastError = "TUN still owned by an earlier service generation (" + claim + ")";
                Log.e(TAG, lastError);
                return false;
            }
            ParcelFileDescriptor fd;
            try {
                fd = establish(s.remark);
            } catch (RuntimeException | Error thrown) {
                LEDGER.releaseTun(generation, true); // claimed, but no TUN was created
                throw thrown;
            }
            if (fd == null) {
                LEDGER.releaseTun(generation, true); // claimed, but no TUN was created
                lastError = "VPN interface not established (permission missing?)";
                Log.e(TAG, lastError);
                return false;
            }
            synchronized (tunLock) {
                if (!isCurrent(myAttempt)) {
                    closeQuietly(fd);
                    LEDGER.releaseTun(generation, true); // claimed, never published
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
            // Each attempt owns its diagnostic. Do not let an earlier core's error
            // leak into this attempt, and do not overwrite adapter-specific failures
            // with a generic "returned false" message below.
            lastError = "";
            try {
                KingTunGenerationLedger.Decision nativeGate = LEDGER.startNative(generation);
                if (nativeGate != KingTunGenerationLedger.Decision.ALLOWED) {
                    throw new IllegalStateException("native start refused by ownership ledger: " + nativeGate);
                }
                beginShadowRun(s);
                beginNative("startCore");
                ok = core.start(new KingCoreSession(s.coreId, s.config, s.remark, s.addr, s.port), (int) fd.getFd());
            } catch (Throwable t) {
                Log.e(TAG, "startCore threw for " + s.coreId, t);
                lastError = "core " + s.coreId + " start failed: " + t.getMessage();
                ok = false;
            } finally {
                endNative();
            }
            if (!ok) {
                // A failed native start is terminal for this shadow run; do not leave
                // an ACTIVE record behind when failover moves to another server.
                recordShadowStartFailure();
            }
            if (ok) {
                boolean startupTraffic = verifyStartupTraffic();
                recordShadowStartup(startupTraffic);
                if (!startupTraffic) {
                    lastError = "core started but real tunnel traffic could not be verified";
                    Log.w(TAG, lastError);
                    ok = false;
                }
            }
            if (!isCurrent(myAttempt)) {
                // Superseded while startCore ran. We still hold coreLock, so no other
                // attempt has touched the core; undo our own start and leave.
                boolean stopped = stopCoreNow();
                if (stopped) closeTun(); else requestTunRelease("stop not verified; TUN retained");
                return false;
            }
            if (!ok) {
                if (lastError == null || lastError.trim().isEmpty()) {
                    lastError = "core " + s.coreId + " start returned false without an adapter error";
                } else if (!lastError.startsWith("core " + s.coreId + " ")) {
                    lastError = "core " + s.coreId + ": " + lastError;
                }
                boolean stopped = stopCoreNow();
                if (stopped) closeTun(); else requestTunRelease("stop not verified; TUN retained");
            }
            return ok;
        } finally {
            coreLock.unlock();
            inFlight.decrementAndGet();
            shutdownSchedulerIfIdleAfterDestroy();
        }
    }

    /**
     * A start may have crossed its final current-attempt check just before onDestroy
     * fenced it. Keep the release scheduler until that in-flight path has exited and
     * both descriptor and process ledger confirm that this generation owns nothing.
     */
    private void shutdownSchedulerIfIdleAfterDestroy() {
        if (!serviceDestroyed || inFlight.get() != 0 || tunOwned()
                || LEDGER.mayAttemptRelease(generation)) return;
        ScheduledExecutorService s;
        synchronized (schedulerLock) {
            if (!serviceDestroyed || inFlight.get() != 0
                    || LEDGER.mayAttemptRelease(generation)) return;
            s = scheduler;
            scheduler = null;
        }
        if (s != null) s.shutdown();
    }

    /**
     * Stale-owner path: the process ledger has positively denied this generation ownership.
     * Its local descriptor must not authorize a retry or keep an executor alive; only an
     * already-running start can still need the scheduler.
     */
    private void shutdownSchedulerIfNoStartInFlightAfterDestroy() {
        if (!serviceDestroyed || inFlight.get() != 0) return;
        ScheduledExecutorService s;
        synchronized (schedulerLock) {
            if (!serviceDestroyed || inFlight.get() != 0) return;
            s = scheduler;
            scheduler = null;
        }
        if (s != null) s.shutdown();
    }

    /** True while this service still owns a TUN descriptor. */
    private boolean tunOwned() {
        synchronized (tunLock) {
            return tun != null;
        }
    }

    /**
     * Requests TUN release retries. Idempotent: one cycle, one scheduled attempt. Only
     * relevant while the TUN is owned; the retry owner decides when it may be released.
     */
    private void requestTunRelease(String reason) {
        // The Java handle may already be absent while the process ledger still records this
        // generation as owner. In that case we still need a verified native stop and ledger release.
        if (!tunOwned() && !LEDGER.mayAttemptRelease(generation)) return;
        final long now = android.os.SystemClock.elapsedRealtime();
        boolean started = tunRetry.request(now, reason);
        // BLOCKED is terminal for request(). The owner may re-arm it explicitly, from a live stop.
        if (!started && LEDGER.mayAttemptRelease(generation)) {
            started = tunRetry.rearm(now, reason);
        }
        if (started && !scheduleTunRetry(0L)) {
            tunRetry.abandon("retry could not be scheduled; TUN retained");
            lastError = "TUN retained: release retry could not be scheduled";
        }
    }

    /**
     * Schedules the single pending retry on the service's existing scheduler. The scheduled task
     * carries the cycle it was created for, so a stale task from an earlier cycle does nothing.
     * After onDestroy, a retry is scheduled only while this generation still owns the TUN, and
     * no new executor is created.
     */
    private boolean scheduleTunRetry(long delayMs) {
        if (serviceDestroyed && !LEDGER.mayAttemptRelease(generation)) return false;
        try {
            synchronized (schedulerLock) {
                // Scheduled task IDs are compared by delayed callbacks; never wrap and alias
                // an old task after an extremely long-lived service process.
                if (tunRetryScheduleSeq == Long.MAX_VALUE) return false;
                ScheduledExecutorService s = scheduler;
                if (s == null || s.isShutdown() || s.isTerminated()) {
                    if (serviceDestroyed) return false;
                    s = Executors.newSingleThreadScheduledExecutor();
                    scheduler = s;
                }
                final long cycle = tunRetry.cycle();
                final long scheduleId = ++tunRetryScheduleSeq;
                ScheduledFuture<?> old = tunRetryTask;
                if (old != null) old.cancel(false);
                tunRetryTask = s.schedule(new TunRetryTask(cycle, scheduleId), Math.max(0L, delayMs), TimeUnit.MILLISECONDS);
            }
            return true;
        } catch (java.util.concurrent.RejectedExecutionException rejected) {
            Log.e(TAG, "TUN release retry could not be scheduled", rejected);
            return false;
        }
    }

    /**
     * Deferred retry. It runs on the scheduler thread, never inside the locks of the caller that
     * scheduled it. A named class rather than a lambda, so the lock-order analyser treats it as a
     * separate thread entry, which is what it is.
     */
    private final class TunRetryTask implements Runnable {
        private final long cycle;
        private final long scheduleId;
        TunRetryTask(long cycle, long scheduleId) {
            this.cycle = cycle;
            this.scheduleId = scheduleId;
        }
        public void run() { runTunRetry(cycle, scheduleId); }
    }

    /**
     * Retry owner: the only place that retries a TUN release. Takes coreLock like every stop,
     * so it never overlaps a start. It never starts a core. The release decision is taken
     * here, at the moment of release: stopCoreNow() verifies the native stop, and
     * closeTun() asks LEDGER, which re-checks the owner generation.
     */
    private void runTunRetry(long cycle, long scheduleId) {
        synchronized (schedulerLock) {
            if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;
            // Clear only the future represented by this exact task. An older runner must
            // never erase the handle for a replacement task scheduled in a newer cycle.
            tunRetryTask = null;
        }
        if (!tunRetry.isPending()) {
            // A retry can be abandoned after its task was queued. If the service was
            // destroyed in the meantime, this callback is the final owner of the idle
            // scheduler and must retire it instead of leaking the executor thread.
            if (serviceDestroyed) shutdownSchedulerIfIdleAfterDestroy();
            return;
        }
        boolean locked = false;
        boolean released = false;
        boolean staleOwner = false;
        try {
            locked = coreLock.tryLock(STOP_LOCK_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
        if (locked) {
            try {
                if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;
                if (!LEDGER.mayAttemptRelease(generation)) {
                    if (!tunOwned()) {
                        released = true; // neither a descriptor nor ledger ownership remains
                    } else {
                        staleOwner = true; // a descriptor exists, but another generation owns it
                    }
                } else {
                    // Ledger ownership, not the Java field, decides whether a release is owed.
                    // closeTun() also reconciles an absent local FD after a verified native stop.
                    boolean verified = stopCoreNow();
                    if (verified) released = closeTun();
                }
            } catch (Throwable t) {
                Log.e(TAG, "TUN release retry failed; TUN retained", t);
            } finally {
                coreLock.unlock();
            }
        }
        if (staleOwner) {
            tunRetry.abandon("stale generation: TUN owned by another service generation");
            lastError = "TUN retained: owned by another service generation";
            Log.e(TAG, lastError);
            if (serviceDestroyed) {
                // This generation no longer owns the TUN; retain the scheduler only until
                // any start already in flight has drained. Do not let a stale local FD keep
                // an otherwise ownerless executor alive forever.
                shutdownSchedulerIfNoStartInFlightAfterDestroy();
            }
            return;
        }
        long now = android.os.SystemClock.elapsedRealtime();
        final KingTunReleaseRetry.Action action;
        synchronized (schedulerLock) {
            // Keep the generation check and state transition atomic with scheduling/re-arming.
            // Otherwise a replacement cycle could be created after the check but before
            // onAttempt(), allowing this stale runner to mutate the new cycle.
            if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;
            action = tunRetry.onAttempt(now, locked, released);
        }
        if (action == KingTunReleaseRetry.Action.RETRY_AFTER) {
            if (!scheduleTunRetry(tunRetry.delayUntilNextMs(now))) {
                tunRetry.abandon("retry could not be scheduled; TUN retained");
                lastError = "TUN retained: release retry could not be scheduled";
            }
        } else if (action == KingTunReleaseRetry.Action.BLOCKED) {
            lastError = "TUN retained: native stop not verified within the release window";
            Log.e(TAG, lastError);
        }
        // After onDestroy the scheduler lives only while a retry is owed. Once the cycle ends,
        // it is shut down here, so no executor is left running.
        if (serviceDestroyed && action != KingTunReleaseRetry.Action.RETRY_AFTER) {
            // A completed retry does not imply all starts have drained. Centralize the
            // decision so inFlight, local TUN and process-ledger ownership are all checked.
            shutdownSchedulerIfIdleAfterDestroy();
        }
    }

    /** Schedule the next watchdog tick (single-shot; each tick reschedules). */
    private void startWatchdog(int delaySec) {
        scheduleTask(this::checkOnce, delaySec);
    }

    /** جدید: schedules one task on the single shared scheduler, replacing any pending tick. */
    private void scheduleTask(Runnable task, int delaySec) {
        synchronized (schedulerLock) {
            if (serviceDestroyed) return; // no new executor after onDestroy
            // Cancellation and replacement are atomic. Cancelling before taking this
            // lock allowed concurrent callers to leave multiple watchdog futures queued.
            ScheduledFuture<?> previous = watchdogTask;
            watchdogTask = null;
            if (previous != null) previous.cancel(false);
            ScheduledExecutorService s = scheduler;
            if (s == null || s.isShutdown() || s.isTerminated()) {
                s = Executors.newSingleThreadScheduledExecutor();
                scheduler = s;
            }
            watchdogTask = s.schedule(task, delaySec, TimeUnit.SECONDS);
        }
    }

    /** جدید: cancels the pending tick. The scheduler thread is reused, never leaked. */
    private void stopWatchdog() {
        synchronized (schedulerLock) {
            ScheduledFuture<?> f = watchdogTask;
            watchdogTask = null;
            if (f != null) f.cancel(false);
        }
    }

    /**
     * WATCHDOG SELF-KILL FIX:
     * The old code returned early when `starting` was true without rescheduling,
     * so if a bringUp() call lasted longer than CHECK_EVERY_SEC (30 s), the
     * watchdog stopped permanently. Now we always reschedule, even when we skip
     * the actual probe.
     */
    private void checkOnce() {
        sampleProcessResources();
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
        KingCoreAdapter core = activeCore;
        final boolean coreUp;
        try {
            coreUp = core.isRunning();
        } catch (Throwable stateError) {
            // A transient JNI/state-query failure must not kill the scheduled watchdog.
            // Keep the current TUN and retry on the next tick; never fail over on unknown state.
            Log.e(TAG, "watchdog could not read core state; retaining current tunnel", stateError);
            synchronized (lock) {
                if (active && !stopping) rescheduleNormal();
            }
            return;
        }
        if ("UNCERTAIN".equals(core.lifecycleState())) {
            // Unverified native state: never fail over on it; keep the tunnel and retry.
            Log.e(TAG, "watchdog: core lifecycle UNCERTAIN; retaining current tunnel, no failover");
            synchronized (lock) {
                if (active && !stopping) rescheduleNormal();
            }
            return;
        }
        ProbeResult pr = coreUp ? probeResult() : ProbeResult.HARD_FAIL;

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
            Log.w(TAG, "switching to next server");
            int next = (currentIdx + 1) % servers.size();
            if (connectFrom(next)) {
                saveState();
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
        scheduleTask(this::retryWholeListNow, delay);
    }

    private void retryWholeListNow() {
        synchronized (lock) {
            retryWaiting = false;
            if (stopping || servers.isEmpty()) return;
            Log.i(TAG, "retrying full server list after backoff");
            if (connectFrom(0)) {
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
        ProbeResult direct = probeOneDirect(url);
        if (direct == ProbeResult.OK) return direct;
        // Legacy Xray profiles may expose the local HTTP inbound; keep that compatibility
        // fallback, but new TUN-native cores are verified with an unproxied request through TUN.
        KingCoreAdapter core = activeCore;
        if (core != null && "xray".equals(core.id())) return probeOneViaLocalProxy(url);
        return direct;
    }

    private boolean verifyStartupTraffic() {
        try {
            String[] urls = nationalMode ? DOMESTIC_PROBE_URLS : INTERNATIONAL_PROBE_URLS;
            int checks = Math.min(2, urls.length);
            for (int i = 0; i < checks; i++) {
                if (probeOneDirect(urls[i], STARTUP_PROBE_TIMEOUT_MS) == ProbeResult.OK) return true;
            }
            return false;
        } catch (RuntimeException | Error probeFailure) {
            // Keep the legacy startup decision and propagate the failure, but always
            // close the observational run so a thrown probe cannot strand ACTIVE state.
            recordShadowStartup(false);
            throw probeFailure;
        }
    }

    private ProbeResult probeOneDirect(String url) {
        return probeOneDirect(url, CHECK_TIMEOUT_MS);
    }

    private ProbeResult probeOneDirect(String url, int timeoutMs) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection(Proxy.NO_PROXY);
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("User-Agent", "Mozilla/5.0 KING-VPN-TUN-PROBE");
            int code = c.getResponseCode();
            return (code >= 200 && code < 500) ? ProbeResult.OK : ProbeResult.SOFT_FAIL;
        } catch (Exception e) {
            return ProbeResult.SOFT_FAIL;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private ProbeResult probeOneViaLocalProxy(String url) {
        HttpURLConnection c = null;
        try {
            Proxy proxy = new Proxy(Proxy.Type.HTTP,
                    new InetSocketAddress("127.0.0.1", LOCAL_HTTP_PORT));
            c = (HttpURLConnection) new URL(url).openConnection(proxy);
            c.setConnectTimeout(CHECK_TIMEOUT_MS);
            c.setReadTimeout(CHECK_TIMEOUT_MS);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("User-Agent", "Mozilla/5.0 KING-VPN-LOCAL-PROBE");
            int code = c.getResponseCode();
            return (code >= 200 && code < 500) ? ProbeResult.OK : ProbeResult.SOFT_FAIL;
        } catch (Exception e) {
            return ProbeResult.SOFT_FAIL;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private ParcelFileDescriptor establish(String remark) {
        try {
            return KingTunCoordinator.establish(
                    this, remark, MTU);
        } catch (Exception e) {
            Log.e(TAG, "establish failed", e);
            lastError = "establish failed: " + e.getMessage();
            return null;
        }
    }
    /** جدید: wires libv2ray exactly once per process. */
    private void wireCoreOnce() {
        if (!xrayCore.wireOnce()) {
            lastError = xrayCore.diagnostic();
            Log.e(TAG, lastError);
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
            cancelShadowRuns("service stop");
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
                    if (stopped) closeTun(); else requestTunRelease("stop not verified; TUN retained");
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
                requestTunRelease(lastError);
            }
            clearState();
            servers.clear();
            try {
                stopForeground(true);
            } catch (Exception ignored) {
            }
            stopSelf();
            // The ledger also matters when the local ParcelFileDescriptor was lost.
            // In-flight start paths get one final chance to unwind before scheduler teardown.
            shutdownSchedulerIfIdleAfterDestroy();
            stopping = false;
            emit("STOPPED", "", -1); // جدید: با هیچ تلاشی تطابق ندارد
        }
    }

    /**
     * Closes the TUN only if the ledger allows it: this generation owns it and the native stop is
     * verified. Returns false when the TUN is still owned (kept for a retry).
     */
    private boolean closeTun() {
        synchronized (tunLock) {
            return releaseTunLocked();
        }
    }

    /** Caller holds tunLock. */
    private boolean releaseTunLocked() {
        if (tun == null && !LEDGER.mayAttemptRelease(generation)) return true;
        // A missing Java descriptor is not proof that the process-scoped ownership record
        // was released. Reconcile the ledger only after the caller has verified native stop.
        KingTunGenerationLedger.Decision d = LEDGER.releaseTun(generation, true);
        if (d != KingTunGenerationLedger.Decision.ALLOWED) {
            lastError = "TUN retained: release refused by ownership ledger (" + d + ")";
            Log.e(TAG, lastError);
            return false;
        }
        ParcelFileDescriptor owned = tun;
        tun = null;
        closeQuietly(owned);
        return true;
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
                o.put("coreId", s.coreId);
                o.put("sourceKind", s.sourceKind);
                o.put("sourceId", s.sourceId);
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
            // Restore transactionally: one damaged backup must not discard valid later targets.
            List<Srv> restored = new ArrayList<>();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) {
                    Log.w(TAG, "skipping malformed saved server at index " + i);
                    continue;
                }
                String config = o.optString("config", "");
                if (config == null || config.isEmpty()) {
                    Log.w(TAG, "skipping saved server without config at index " + i);
                    continue;
                }
                String savedCoreId = o.optString("coreId", "xray");
                if (savedCoreId == null || savedCoreId.trim().isEmpty()) {
                    savedCoreId = "xray";
                }
                restored.add(new Srv(config, o.optString("remark"),
                        o.optString("addr"), o.optString("port"), savedCoreId,
                        o.optString("sourceKind", "ONLINE"),
                        o.optString("sourceId", "restored-state")));
            }
            if (restored.isEmpty()) {
                servers.clear();
                return false;
            }
            // Read every persisted scalar before publishing the restored list. A type-corrupt
            // preference must not leave a half-committed in-memory recovery state.
            int savedIndex = sp.getInt("idx", 0);
            boolean restoredNationalMode = sp.getBoolean("national", false);
            servers.clear();
            servers.addAll(restored);
            currentIdx = Math.max(0, Math.min(savedIndex, servers.size() - 1));
            listExhaustedStreak = 0;
            healthyStreak = 0;
            nationalMode = restoredNationalMode;
            return true;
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

    /**
     * Shadow mode (see KingFailoverShadow). Computes the proposed KingFailoverSelection order next to
     * the live order and logs only counts and the first divergence index. It never changes the live
     * order, never touches the TUN or the core lifecycle, and never lets an exception reach the start path.
     * Set SHADOW_FAILOVER_SELECTION to false to turn it off completely.
     */
    private static final boolean SHADOW_FAILOVER_SELECTION = true;

    /**
     * Session 31 shadow run tracking. Records the lifecycle of each connection attempt and the startup-probe result.
     * It never decides anything: the startup gate, the core order, the TUN and failover are unchanged by these
     * methods. Every method swallows its own RuntimeException, so a fault here cannot break the connection.
     * Set SHADOW_RUN_TRACKING to false to turn it off completely.
     */
    private static final boolean SHADOW_RUN_TRACKING = true;
    /** One active shadow run owner; every terminal path clears its token. */
    private final KingShadowRunOwner shadowRunOwner = new KingShadowRunOwner();

    private void beginShadowRun(Srv s) {
        if (!SHADOW_RUN_TRACKING) return;
        try {
            // begin() cancels the previous active token before replacing it, including
            // when failover moves to a different config/resource identity.
            shadowRunOwner.begin(KingRunIds.resourceIdFor(s.config), s.config, s.coreId,
                    STARTUP_PROBE_TIMEOUT_MS * 4L, android.os.SystemClock.elapsedRealtime());
        } catch (RuntimeException e) {
            Log.w(TAG, "shadow run not started");
        }
    }

    private void recordShadowStartup(boolean startupTraffic) {
        if (!SHADOW_RUN_TRACKING) return;
        try {
            KingRunLedger.Accept accept = shadowRunOwner.complete(
                    startupTraffic ? "startup-probe-ok" : "startup-probe-failed",
                    android.os.SystemClock.elapsedRealtime());
            Log.i(TAG, "shadow run: startup_probe=" + (startupTraffic ? "ok" : "failed") + " recorded=" + accept);
        } catch (RuntimeException e) {
            Log.w(TAG, "shadow run record skipped");
        }
    }

    private void recordShadowStartFailure() {
        if (!SHADOW_RUN_TRACKING) return;
        try {
            KingRunLedger.Accept accept = shadowRunOwner.complete(
                    "core-start-failed", android.os.SystemClock.elapsedRealtime());
            Log.i(TAG, "shadow run: core_start=failed recorded=" + accept);
        } catch (RuntimeException e) {
            Log.w(TAG, "shadow start-failure record skipped");
        }
    }

    private void cancelShadowRuns(String why) {
        if (!SHADOW_RUN_TRACKING) return;
        try {
            int cancelled = shadowRunOwner.cancelAll();
            Log.i(TAG, "shadow runs cancelled: " + cancelled + " (" + why + ")");
        } catch (RuntimeException e) {
            Log.w(TAG, "shadow run cancel skipped");
        }
    }

    private static void shadowFailoverCompare(Srv first, List<Srv> rawBackups, List<Srv> currentBackups) {
        if (!SHADOW_FAILOVER_SELECTION) return;
        try {
            KingFailoverPlanner.Candidate head = KingFailoverPlanner.Candidate.create(
                    first.config, first.remark, first.addr, first.port, first.coreId);
            List<KingFailoverPlanner.Candidate> current =
                    KingFailoverPlanner.plan(head, toCandidates(currentBackups));
            List<KingFailoverPlanner.Candidate> proposed =
                    KingFailoverSelection.select(head, toCandidates(rawBackups), null);
            Log.i(TAG, KingFailoverShadow.compare(current, proposed));
        } catch (RuntimeException e) {
            Log.w(TAG, "shadow failover comparison skipped");
        }
    }

    private static List<KingFailoverPlanner.Candidate> toCandidates(List<Srv> in) {
        List<KingFailoverPlanner.Candidate> out = new ArrayList<>(in.size());
        for (Srv s : in) {
            out.add(KingFailoverPlanner.Candidate.create(s.config, s.remark, s.addr, s.port, s.coreId));
        }
        return out;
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

    private static List<Srv> parseBackups(String raw, String defaultCoreId) {
        List<Srv> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                // A malformed element must not discard valid failover entries after it.
                JSONObject o = arr.optJSONObject(i);
                if (o == null) {
                    Log.w(TAG, "skipping malformed backup entry at index " + i);
                    continue;
                }
                String cfg = o.optString("config", "");
                if (!cfg.isEmpty()) {
                    String backupCoreId = o.optString("coreId", "");
                    if (backupCoreId == null || backupCoreId.trim().isEmpty()) {
                        backupCoreId = defaultCoreId;
                    }
                    out.add(new Srv(cfg, o.optString("remark"),
                            o.optString("addr"), o.optString("port"), backupCoreId,
                            o.optString("sourceKind", "ONLINE"),
                            o.optString("sourceId", "backup-payload")));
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
        if (instance == this) instance = null; // جدید
        // Fence every in-flight start before deciding whether a post-destroy release
        // scheduler is needed. A start that already passed its current-attempt check
        // is counted by inFlight and may still publish/need to release its TUN.
        requestStop();
        ensureTunReleaseScheduler();
        serviceDestroyed = true;
        unregisterNetworkCallback();
        LEDGER.markDestroyed(generation);
        stopWatchdog();
        ScheduledExecutorService sch;
        boolean releaseMayBeNeeded = LEDGER.mayAttemptRelease(generation);
        // A start may have passed its current-attempt fence before onDestroy requested stop.
        // It can still acquire the TUN and need a verified release retry after this snapshot.
        // Keep the executor until both in-flight starts and ledger ownership have drained.
        boolean cleanupMayBeNeeded = releaseMayBeNeeded || inFlight.get() != 0;
        synchronized (schedulerLock) {
            sch = scheduler;
            if (sch == null && cleanupMayBeNeeded) {
                // Recover a scheduler lost between the initial ownership check and teardown.
                // The ledger is the authoritative generation owner; do not acquire tunLock here.
                try {
                    sch = Executors.newSingleThreadScheduledExecutor();
                    scheduler = sch;
                } catch (RuntimeException unavailable) {
                    lastError = "TUN retained: release scheduler could not be restored during destroy";
                    Log.e(TAG, lastError, unavailable);
                }
            }
            if (!cleanupMayBeNeeded) scheduler = null;
        }
        if (sch != null && cleanupMayBeNeeded) {
            // Keep the executor while a start is in flight or this generation owes a TUN release.
            // shutdownSchedulerIfIdleAfterDestroy() retires it after both conditions clear.
            if (releaseMayBeNeeded) {
                lastError = "TUN retained at service destroy until the native stop is verified";
            }
        } else if (sch != null) {
            sch.shutdownNow();
        }
        // The core must stop so its local ports are released. Run it on the worker; shutdown()
        // still runs queued tasks, so this does not block the main thread.
        ExecutorService finalWorker;
        synchronized (workerLock) {
            // Detach under the submission lock, but never enqueue a task that can acquire
            // service locks while workerLock is held. This keeps the lock graph acyclic.
            finalWorker = worker;
            worker = null;
        }
        boolean fallbackStop = false;
        if (finalWorker != null) {
            try {
                // All earlier submissions precede this cleanup on the single-thread executor.
                finalWorker.execute(this::stopEverything);
            } catch (java.util.concurrent.RejectedExecutionException e) {
                Log.w(TAG, "worker rejected final cleanup; using fallback", e);
                fallbackStop = true;
            } finally {
                finalWorker.shutdown();
            }
        } else {
            fallbackStop = true;
        }
        if (fallbackStop) runFallback(this::stopEverything);
        super.onDestroy();
    }


    /**
     * Ensures a live owner has an executor available for verified TUN release.
     * This is called before serviceDestroyed is set, and never creates a second
     * scheduler when the existing one is still usable.
     */
    private void ensureTunReleaseScheduler() {
        // Do not nest schedulerLock inside tunLock: release requests can schedule while
        // holding tunLock. The process ledger is authoritative even if this object lost its FD.
        if (!tunOwned() && !LEDGER.mayAttemptRelease(generation) && inFlight.get() == 0) return;
        synchronized (schedulerLock) {
            ScheduledExecutorService current = scheduler;
            if (current != null && !current.isShutdown() && !current.isTerminated()) return;
            try {
                scheduler = Executors.newSingleThreadScheduledExecutor();
            } catch (RuntimeException unavailable) {
                lastError = "TUN retained: release scheduler could not be restored";
                Log.e(TAG, lastError, unavailable);
            }
        }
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
