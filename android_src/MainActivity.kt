package com.kingvpn.king_vpn

import dev.amirzr.flutter_v2ray_client.v2ray.services.V2rayVPNService
import android.app.ActivityManager
import android.os.PowerManager
import android.os.StatFs
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

// KINGVPN: کانال ارتباطی Flutter با سرویس VPN خودمان (کانال: king/vpn)
//
// IMPROVEMENTS over previous version:
//   • Every channel handler wrapped in try/catch: no handler can crash the app.
//     Previously a single exception inside any handler (e.g. startForegroundService
//     on Android 12+ when the app was backgrounded) would surface as a
//     MissingPluginException in Dart with no root cause.
//   • Errors are returned via result.error() with the actual message and stack
//     trace, so the Dart side logs the real cause instead of a generic failure.
//   • KingDiag.install() is now inside a try/catch: if the crash recorder fails
//     to install (e.g. on some Samsung One UI builds), the app still opens.
//   • vpnSettings now returns a descriptive error message instead of null when
//     both VPN and wireless settings intents fail.
//   • Added a defensive guard around runOnUiThread so a late result after
//     activity destruction cannot crash the process.
class MainActivity : FlutterActivity() {

    // FIX #63: true only while a Flutter engine is attached to this Activity.
    // Dart uses vpn/bg 'alive' to tell whether the app is still running; before this
    // it always answered true, even after the app was closed from recents.
    @Volatile private var engineAttached = false
    private var mySink: KingVpnService.StatusSink? = null

    // Diagnostics are serialized and bounded; repeated channel calls cannot create
    // an unbounded number of native threads or queue unlimited trace reads.
    private val diagnosticExecutor = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(8),
        { task -> Thread(task, "KingDiagReader").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        // KINGDIAG: install the crash recorder before super.onCreate so crashes
        // during startup are also captured. If it fails, the app must still open.
        try {
            KingDiag.install(applicationContext)
        } catch (_: Throwable) {
            // Never let diagnostics take down the app
        }
        super.onCreate(savedInstanceState)
    }

    override fun onDestroy() {
        engineAttached = false
        if (KingVpnService.statusSink === mySink) KingVpnService.statusSink = null
        mySink = null
        diagnosticExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        engineAttached = false
        if (KingVpnService.statusSink === mySink) KingVpnService.statusSink = null // مشکل ۱۰
        mySink = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        engineAttached = true

        // ---- Channel 1: king/vpn (start / stop the own VPN service) ----
        val kingVpnChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "king/vpn")
        // جدید: the native outcome of a start (CONNECTED / FAILED / STOPPED) goes to Dart as 'status'
        // FIX #83: every status carries the attempt id of the start it belongs to, so Dart
        // can drop late messages from an earlier attempt.
        val sink = KingVpnService.StatusSink { state, error, attempt ->
            runOnUiThread {
                if (!engineAttached || isFinishing || isDestroyed) return@runOnUiThread
                try {
                    kingVpnChannel.invokeMethod(
                        "status",
                        mapOf("state" to state, "error" to error, "attempt" to attempt)
                    )
                } catch (_: Throwable) {
                    // Activity or engine already gone; nothing to report to
                }
            }
        }
        mySink = sink
        KingVpnService.statusSink = sink
        kingVpnChannel
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "start" -> {
                            val i = Intent(this, KingVpnService::class.java)
                            i.action = KingVpnService.ACTION_START
                            i.putExtra(KingVpnService.EXTRA_CONFIG,
                                call.argument<String>("config") ?: "")
                            i.putExtra(KingVpnService.EXTRA_REMARK,
                                call.argument<String>("remark") ?: "")
                            i.putExtra(KingVpnService.EXTRA_ADDR,
                                call.argument<String>("addr") ?: "")
                            i.putExtra(KingVpnService.EXTRA_PORT,
                                call.argument<String>("port") ?: "")
                            // BACKUPFIX: forward the failover list from Dart
                            // to the native service (was silently dropped)
                            i.putExtra(KingVpnService.EXTRA_BACKUPS,
                                call.argument<String>("backups") ?: "")
                            i.putExtra(KingVpnService.EXTRA_NATIONAL,
                                call.argument<Boolean>("national") ?: false)
                            // Flutter's current per-app profile is an explicit package list.
                            // Filter untrusted codec values before placing them in the service Intent.
                            val rawBlockedApps = call.argument<List<*>>("blockedApps") ?: emptyList<Any>()
                            if (rawBlockedApps.size > 1000 || rawBlockedApps.any { it !is String }) {
                                result.error(
                                    "APP_ROUTING_LIMIT",
                                    "The app-routing profile must contain at most 1000 package-name strings",
                                    null
                                )
                                return@setMethodCallHandler
                            }
                            val blockedApps = rawBlockedApps
                                .map { (it as String).trim() }
                                .filter { it.isNotEmpty() }
                                .distinct()
                            i.putStringArrayListExtra(
                                KingVpnService.EXTRA_BYPASS_APPS,
                                ArrayList(blockedApps)
                            )
                            i.putExtra(KingVpnService.EXTRA_ATTEMPT,
                                call.argument<Int>("attempt") ?: 0)
                            ContextCompat.startForegroundService(this, i)
                            result.success(true)
                        }
                        "stop" -> {
                            // جدید: call the running service directly. startService from the
                            // background is refused on Android 12+; a direct call is not.
                            KingVpnService.instance?.stopFromApp()
                            result.success(true)
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    // Surfaced to Dart as a real exception, not a silent drop
                    result.error("KING_VPN_ERROR", t.message, t.stackTraceToString())
                }
            }

        // ---- Channel 2: vpn/bg (alive / back / vpnSettings) ----
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "vpn/bg")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "alive" -> result.success(
                            engineAttached && !isFinishing && !isDestroyed
                        )
                        "kingVpnTunnelActive" -> {
                            // This proves plugin daemon-process liveness only, not Xray core health or traffic flow.
                            result.success(V2rayVPNService.isKingVpnTunnelActive(this))
                        }
                        "kingVpnTransportActive" -> {
                            // Ask Android whether this app's active default network is a VPN transport.
                            val connectivity = getSystemService(android.net.ConnectivityManager::class.java)
                            val capabilities = if (connectivity == null) {
                                null
                            } else {
                                val activeNetwork = connectivity.activeNetwork
                                if (activeNetwork == null) null else connectivity.getNetworkCapabilities(activeNetwork)
                            }
                            result.success(
                                capabilities?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
                            )
                        }
                        "back" -> {
                            moveTaskToBack(true)
                            result.success(true)
                        }
                        "vpnSettings" -> {
                            try {
                                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                                result.success(true)
                            } catch (e: Exception) {
                                try {
                                    startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                                    result.success(true)
                                } catch (fallback: Exception) {
                                    result.error(
                                        "VPN_SETTINGS_UNAVAILABLE",
                                        "Android VPN settings could not be opened " +
                                            "(vpn: ${e.message}, wireless: ${fallback.message})",
                                        null
                                    )
                                }
                            }
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("BG_CHANNEL_ERROR", t.message, t.stackTraceToString())
                }
            }

        // ---- Channel: king/ai_device (measured runtime resource snapshot) ----
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "king/ai_device")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "snapshot" -> {
                            val activityManager = getSystemService(ACTIVITY_SERVICE) as ActivityManager
                            val memory = ActivityManager.MemoryInfo()
                            activityManager.getMemoryInfo(memory)
                            val storage = StatFs(filesDir.absolutePath)
                            val powerManager = getSystemService(POWER_SERVICE) as PowerManager
                            val thermalStatus = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                try { powerManager.currentThermalStatus } catch (_: Throwable) { null }
                            } else null
                            result.success(mapOf(
                                "physicalMemoryBytes" to memory.totalMem,
                                "availableMemoryBytes" to memory.availMem,
                                "totalStorageBytes" to storage.totalBytes,
                                "freeStorageBytes" to storage.availableBytes,
                                "lowMemory" to memory.lowMemory,
                                "thermalStatus" to thermalStatus,
                                "processorCount" to Runtime.getRuntime().availableProcessors(),
                                "supportedAbis" to Build.SUPPORTED_ABIS.toList()
                            ))
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("KING_AI_DEVICE_RESOURCES", t.message, t.stackTraceToString())
                }
            }
        // ---- Channel 3: king/share (Android share sheet for offline sharing) ----
        // KINGSHARE: uses Android's own share sheet (Bluetooth, SMS, Nearby Share,
        // Telegram, email, etc.) instead of hand-rolled Bluetooth/Wi-Fi Direct.
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "king/share")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "shareText" -> {
                            val text = call.argument<String>("text") ?: ""
                            val subject = call.argument<String>("subject") ?: ""
                            if (text.isEmpty()) {
                                result.error("SHARE_EMPTY", "nothing to share", null)
                                return@setMethodCallHandler
                            }
                            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, text)
                                if (subject.isNotEmpty()) {
                                    putExtra(Intent.EXTRA_SUBJECT, subject)
                                }
                            }
                            val chooserTitle = subject.ifEmpty { "اشتراک‌گذاری" }
                            startActivity(Intent.createChooser(sendIntent, chooserTitle))
                            result.success(true)
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("SHARE_FAILED", t.message, t.stackTraceToString())
                }
            }

        // ---- Channel 5: king/update (verified APK installer handoff) ----
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "king/update")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "installApk" -> {
                            val path = call.argument<String>("path")?.trim().orEmpty()
                            val apk = File(path).canonicalFile
                            val expectedUpdateDir = File(cacheDir, "king_updates").canonicalFile
                            val apkSize = apk.length()
                            // The method channel is an internal trust boundary: only accept the
                            // exact app-private cache asset that Dart just SHA-256 verified.
                            // Never let an arbitrary local path be handed to Android's installer.
                            if (!apk.isFile ||
                                apk.parentFile != expectedUpdateDir ||
                                apk.name != "king-vpn-update.apk" ||
                                apkSize !in 1L..(300L * 1024L * 1024L)) {
                                result.error("UPDATE_APK_INVALID", "Verified APK file is missing or invalid", null)
                                return@setMethodCallHandler
                            }
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                                !packageManager.canRequestPackageInstalls()) {
                                val settingsIntent = Intent(
                                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                    Uri.parse("package:$packageName")
                                )
                                startActivity(settingsIntent)
                                result.success("permission_required")
                                return@setMethodCallHandler
                            }
                            val contentUri = FileProvider.getUriForFile(
                                this,
                                "$packageName.fileprovider",
                                apk
                            )
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(contentUri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                            startActivity(installIntent)
                            result.success("installer_opened")
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("UPDATE_INSTALL_FAILED", t.message, t.stackTraceToString())
                }
            }

        // ---- Channel 4: king/diag (crash + process-exit forensics) ----
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "king/diag")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "lastCrash", "lastExit" -> {
                            val wantCrash = call.method == "lastCrash"
                            diagnosticExecutor.execute {
                                val text = try {
                                    if (wantCrash) {
                                        KingDiag.takeLastCrash(applicationContext)
                                    } else {
                                        KingDiag.lastExits(applicationContext)
                                    }
                                } catch (_: Throwable) {
                                    ""
                                }
                                try {
                                    if (!isFinishing && !isDestroyed && engineAttached) {
                                        runOnUiThread {
                                            if (!isFinishing && !isDestroyed && engineAttached) {
                                                result.success(text)
                                            }
                                        }
                                    }
                                } catch (_: Throwable) {
                                    // Activity or Flutter engine gone before reply — ignore
                                }
                            }
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("DIAG_ERROR", t.message, t.stackTraceToString())
                }
            }
    }
}
