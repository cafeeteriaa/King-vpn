package com.kingvpn.king_vpn

import android.content.Intent
import android.content.IntentFilter
import android.app.ActivityManager
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.os.BatteryManager
import android.os.PowerManager
import android.os.Bundle
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import java.io.File
import java.security.MessageDigest
import java.util.Locale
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
                        "kingVpnTunnelActive" -> result.success(KingVpnService.tunnelConnected)
                        "kingVpnServiceRunning" -> result.success(KingVpnService.instance != null)
                        "vpnTransportActive" -> {
                            val connectivityManager =
                                getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
                            val vpnTransportActive = connectivityManager.allNetworks.any { network ->
                                connectivityManager.getNetworkCapabilities(network)?.hasTransport(
                                    android.net.NetworkCapabilities.TRANSPORT_VPN
                                ) == true
                            }
                            result.success(vpnTransportActive)
                        }
                        "resourceSnapshot" -> {
                            val manager = getSystemService(ACTIVITY_SERVICE) as ActivityManager
                            val memory = ActivityManager.MemoryInfo()
                            manager.getMemoryInfo(memory)
                            val runtime = Runtime.getRuntime()
                            val usedHeap = runtime.totalMemory() - runtime.freeMemory()
                            val heapHeadroom = (runtime.maxMemory() - usedHeap).coerceAtLeast(0L)
                            val batteryManager = getSystemService(BATTERY_SERVICE) as BatteryManager
                            var batteryPercent = batteryManager.getIntProperty(
                                BatteryManager.BATTERY_PROPERTY_CAPACITY
                            )
                            if (batteryPercent !in 0..100) {
                                val batteryIntent = registerReceiver(
                                    null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)
                                )
                                val level = batteryIntent?.getIntExtra("level", -1) ?: -1
                                val scale = batteryIntent?.getIntExtra("scale", -1) ?: -1
                                batteryPercent = if (level >= 0 && scale > 0) {
                                    (level * 100 / scale).coerceIn(0, 100)
                                } else -1
                            }
                            val powerManager = getSystemService(POWER_SERVICE) as PowerManager
                            // Unknown thermal telemetry is restrictive: never infer a cool device
                            // on Android versions that do not expose thermal status.
                            val thermalRestricted = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
                                powerManager.currentThermalStatus >= PowerManager.THERMAL_STATUS_MODERATE
                            val connectivityManager =
                                getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
                            val metered = connectivityManager.isActiveNetworkMetered
                            result.success(mapOf(
                                "memoryClassMb" to manager.memoryClass,
                                "largeMemoryClassMb" to manager.largeMemoryClass,
                                "availableMemoryMb" to (memory.availMem / (1024L * 1024L)),
                                "totalMemoryMb" to (memory.totalMem / (1024L * 1024L)),
                                "lowMemory" to memory.lowMemory,
                                "heapHeadroomMb" to (heapHeadroom / (1024L * 1024L)),
                                "maxHeapMb" to (runtime.maxMemory() / (1024L * 1024L)),
                                "batteryPercent" to batteryPercent,
                                "thermalRestricted" to thermalRestricted,
                                "metered" to metered
                            ))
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
                            val expectedSha256 = call.argument<String>("sha256")
                                ?.trim()?.lowercase(Locale.ROOT).orEmpty()
                            // Validate both the private cache location and the digest supplied
                            // by Dart. The native boundary independently hashes the exact file
                            // immediately before handing it to Package Installer.
                            if (!apk.isFile ||
                                apk.parentFile != expectedUpdateDir ||
                                apk.name != "king-vpn-update.apk" ||
                                apkSize !in 1L..(300L * 1024L * 1024L)) {
                                result.error("UPDATE_APK_INVALID", "Verified APK file is missing or invalid", null)
                                return@setMethodCallHandler
                            }
                            if (!Regex("^[0-9a-f]{64}$").matches(expectedSha256)) {
                                result.error("UPDATE_APK_HASH_INVALID", "A valid SHA-256 digest is required", null)
                                return@setMethodCallHandler
                            }
                            verifyAndInstallApk(apk, expectedSha256, result)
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
                            Thread {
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
                                    runOnUiThread { result.success(text) }
                                } catch (_: Throwable) {
                                    // Activity gone before we could reply — ignore
                                }
                            }.start()
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("DIAG_ERROR", t.message, t.stackTraceToString())
                }
            }
    }


    /**
     * Re-check the APK at the native trust boundary. Dart's verification is useful,
     * but a file can be replaced between verification and installer handoff.
     * Hashing runs off the UI thread so a large APK cannot freeze the Activity.
     */
    private fun verifyAndInstallApk(
        apk: File,
        expectedSha256: String,
        result: MethodChannel.Result
    ) {
        Thread({
            val actualSha256 = try {
                val digest = MessageDigest.getInstance("SHA-256")
                apk.inputStream().buffered().use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (count > 0) digest.update(buffer, 0, count)
                    }
                }
                digest.digest().joinToString("") { byte ->
                    "%02x".format(byte.toInt() and 0xff)
                }
            } catch (error: Throwable) {
                runOnUiThread {
                    result.error("UPDATE_APK_HASH_FAILED", error.message, error.stackTraceToString())
                }
                return@Thread
            }

            runOnUiThread {
                if (!MessageDigest.isEqual(
                        actualSha256.toByteArray(Charsets.US_ASCII),
                        expectedSha256.toByteArray(Charsets.US_ASCII)
                    )
                ) {
                    result.error("UPDATE_APK_HASH_MISMATCH", "APK changed after SHA-256 verification; installation blocked", null)
                    return@runOnUiThread
                }
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                        !packageManager.canRequestPackageInstalls()
                    ) {
                        val settingsIntent = Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:$packageName")
                        )
                        startActivity(settingsIntent)
                        result.success("permission_required")
                        return@runOnUiThread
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
                } catch (error: Throwable) {
                    result.error("UPDATE_INSTALL_FAILED", error.message, error.stackTraceToString())
                }
            }
        }, "KingApkIntegrityCheck").apply {
            isDaemon = true
            start()
        }
    }

}
