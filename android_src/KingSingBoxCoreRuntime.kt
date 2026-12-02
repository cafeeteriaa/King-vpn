package com.kingvpn.king_vpn

import android.net.VpnService
import android.util.Log
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/** One shared libbox runtime serves sing-box, Hysteria 2, Shadowsocks and WireGuard profiles. */
class KingSingBoxCoreRuntime(private val service: VpnService) {
    @Volatile private var running = false
    private var commandServer: CommandServer? = null
    private var platform: KingSingBoxPlatformInterface? = null

    @Synchronized
    fun start(session: KingCoreSession, tunFd: Int): Boolean {
        if (commandServer != null || platform != null) stop()
        val config = normalizeConfig(session)
        ensureSetup()
        val platformBridge = KingSingBoxPlatformInterface(service, tunFd)
        val serviceStopped = AtomicBoolean(false)
        val handler = KingSingBoxCommandServerHandler {
            serviceStopped.set(true)
            running = false
            platformBridge.closeTunDescriptors()
        }
        val server = CommandServer(handler, platformBridge)
        platform = platformBridge
        commandServer = server
        try {
            server.start()
            server.startOrReloadService(config, OverrideOptions().apply { autoRedirect = false })
            if (serviceStopped.get()) throw IllegalStateException("libbox stopped during startup")
            running = true
            if (serviceStopped.get()) {
                running = false
                throw IllegalStateException("libbox stopped during startup")
            }
            return true
        } catch (error: Throwable) {
            Log.e("KingSingBox", "Core startup failed for ${session.coreId}", error)
            try { server.closeService() } catch (closeError: Throwable) { error.addSuppressed(closeError) }
            try { server.close() } catch (closeError: Throwable) { error.addSuppressed(closeError) }
            platformBridge.closeTunDescriptors()
            commandServer = null
            platform = null
            running = false
            throw IllegalStateException("sing-box runtime failed to start: ${error.message}", error)
        }
    }

    @Synchronized
    fun stop() {
        val server = commandServer
        if (server == null) {
            platform?.closeTunDescriptors()
            platform = null
            running = false
            return
        }
        server.closeService()
        server.close()
        platform?.closeTunDescriptors()
        commandServer = null
        platform = null
        running = false
    }

    fun isRunning(): Boolean = running

    private fun normalizeConfig(session: KingCoreSession): String {
        val root = try { JSONObject(session.config) } catch (error: Exception) {
            throw IllegalArgumentException("Expected a sing-box JSON configuration", error)
        }
        val outbounds = root.optJSONArray("outbounds")
            ?: throw IllegalArgumentException("sing-box configuration has no outbounds")
        val requiredType = when (session.coreId) {
            "hysteria2" -> "hysteria2"
            "shadowsocks" -> "shadowsocks"
            "wireguard" -> "wireguard"
            else -> null
        }
        if (requiredType != null && (0 until outbounds.length()).none {
                outbounds.optJSONObject(it)?.optString("type") == requiredType
            }) {
            throw IllegalArgumentException("Profile does not contain the requested $requiredType outbound")
        }
        if (outbounds.length() == 0) throw IllegalArgumentException("sing-box configuration has no outbound")

        val inbounds = root.optJSONArray("inbounds") ?: JSONArray()
        val tunInbounds = (0 until inbounds.length()).mapNotNull { index ->
            inbounds.optJSONObject(index)?.takeIf { it.optString("type") == "tun" }
        }
        if (tunInbounds.size > 1) throw IllegalArgumentException("Only one shared TUN inbound is allowed")
        val tun = tunInbounds.firstOrNull() ?: JSONObject().also {
            it.put("type", "tun")
            it.put("tag", "king-tun")
            inbounds.put(it)
        }
        tun.put("address", JSONArray()
            .put("26.26.26.1/30")
            .put("fd00:1:fd00:1:fd00:1:fd00:1/126"))
        tun.put("mtu", 1500)
        tun.put("auto_route", false)
        root.put("inbounds", inbounds)
        val route = root.optJSONObject("route") ?: JSONObject()
        route.put("auto_detect_interface", true)
        root.put("route", route)
        return root.toString()
    }

    private fun ensureSetup() {
        if (setupComplete) return
        synchronized(SETUP_LOCK) {
            if (setupComplete) return
            val working = File(service.filesDir, "king-singbox").apply { mkdirs() }
            val options = SetupOptions().apply {
                basePath = service.filesDir.path
                workingPath = working.path
                tempPath = service.cacheDir.path
                fixAndroidStack = true
                logMaxLines = 3000
                debug = false
                crashReportSource = "KING VPN"
                appVersion = service.packageManager.getPackageInfo(service.packageName, 0).versionName ?: "unknown"
                appMarketingVersion = appVersion
                oomKillerEnabled = false
                oomKillerDisabled = true
                oomMemoryLimit = 0L
                powerReportEnabled = false
                platformMetadata = JSONObject().put("os", "Android").put("sdk", android.os.Build.VERSION.SDK_INT).toString()
            }
            Libbox.setLocale(Locale.getDefault().toLanguageTag())
            Libbox.setup(options)
            setupComplete = true
        }
    }

    companion object {
        private val SETUP_LOCK = Any()
        @Volatile private var setupComplete = false
    }
}
