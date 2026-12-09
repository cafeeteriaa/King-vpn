package com.kingvpn.king_vpn

import android.net.VpnService
import android.util.Log
import android.util.Base64
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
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

            if (serviceStopped.get()) {
                platformBridge.closeTunDescriptors()
                commandServer = null
                platform = null
                running = false
            } else {
                // A failed start call is not proof that native startup was cancelled.
                // Keep the server and TUN owner reachable and report "running/uncertain"
                // so the service's stop path cannot close the descriptor prematurely.
                running = true
            }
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

        var closeFailure: Throwable? = null
        try {
            server.closeService()
        } catch (error: Throwable) {
            closeFailure = error
            Log.e("KingSingBox", "libbox closeService failed", error)
        }
        try {
            server.close()
        } catch (error: Throwable) {
            if (closeFailure == null) closeFailure = error else closeFailure?.addSuppressed(error)
            Log.e("KingSingBox", "libbox command server close failed", error)
        }

        // closeService's stop callback is the runtime's positive shutdown signal.
        // If it never arrived, keep the platform and duplicated TUN descriptors
        // reachable so a later stop/recovery attempt can finish safely.
        if (running) {
            throw IllegalStateException(
                "libbox shutdown was not confirmed; retaining TUN descriptors",
                closeFailure
            )
        }

        platform?.closeTunDescriptors()
        commandServer = null
        platform = null
        running = false
        if (closeFailure != null) {
            throw IllegalStateException("libbox stopped with teardown errors", closeFailure)
        }
    }

    fun isRunning(): Boolean = running

    private fun normalizeConfig(session: KingCoreSession): String {
        val raw = session.config.trim()
        val root = if (raw.startsWith("{")) {
            try { JSONObject(raw) } catch (error: Exception) {
                throw IllegalArgumentException("Invalid sing-box JSON configuration", error)
            }
        } else {
            when {
                raw.startsWith("hy2://", true) || raw.startsWith("hysteria2://", true) || raw.startsWith("hysteria://", true) ->
                    buildSingleOutbound(parseHysteria2Uri(raw))
                raw.startsWith("ss://", true) || raw.startsWith("shadowsocks://", true) -> buildSingleOutbound(parseShadowsocksUri(raw))
                raw.startsWith("wireguard://", true) || raw.startsWith("wg://", true) ->
                    buildWireGuardUri(raw)
                raw.startsWith("[Interface]", true) || raw.contains("[Interface]", true) ->
                    buildWireGuardConfig(raw)
                else -> throw IllegalArgumentException("Unsupported profile format for ${session.coreId}")
            }
        }

        val outbounds = root.optJSONArray("outbounds")
            ?: throw IllegalArgumentException("sing-box configuration has no outbounds")
        if (!root.has("dns")) {
            val routeFinal = root.optJSONObject("route")?.optString("final")?.takeIf { it.isNotBlank() }
            val firstOutbound = outbounds.optJSONObject(0)?.optString("tag")?.takeIf { it.isNotBlank() }
            root.put("dns", defaultDnsConfig(routeFinal ?: firstOutbound ?: "direct"))
            for (index in 0 until outbounds.length()) {
                val outbound = outbounds.optJSONObject(index) ?: continue
                val serverHost = outbound.optString("server")
                if (serverHost.isNotBlank() && !outbound.has("domain_resolver")) {
                    outbound.put("domain_resolver", "king-bootstrap")
                }
            }
        }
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
        // Preserve user-supplied native TUN addressing and MTU. Defaults are
        // injected only when absent; silently replacing profile values loses
        // legitimate per-profile configuration during normalization.
        if (!tun.has("address")) {
            tun.put("address", JSONArray()
                .put("26.26.26.1/30")
                .put("fd00:1:fd00:1:fd00:1:fd00:1/126"))
        }
        val mtu = if (tun.has("mtu")) tun.optInt("mtu", -1) else 1500
        if (mtu !in 576..9000) {
            throw IllegalArgumentException("sing-box TUN MTU is outside the supported 576..9000 range")
        }
        if (!tun.has("mtu")) tun.put("mtu", mtu)
        // Android VpnService already owns default routes; libbox consumes the shared TUN only.
        // This is a deliberate runtime ownership invariant, not a profile rewrite.
        tun.put("auto_route", false)
        root.put("inbounds", inbounds)
        val route = root.optJSONObject("route") ?: JSONObject()
        if (!route.has("auto_detect_interface")) {
            route.put("auto_detect_interface", true)
        }
        root.put("route", route)
        return root.toString()
    }

    private fun buildSingleOutbound(outbound: JSONObject): JSONObject {
        val root = JSONObject()
        root.put("log", JSONObject().put("level", "warn"))
        root.put("outbounds", JSONArray()
            .put(outbound.put("tag", "proxy"))
            .put(JSONObject().put("type", "direct").put("tag", "direct"))
            .put(JSONObject().put("type", "block").put("tag", "block")))
        root.put("route", JSONObject().put("final", "proxy").put("auto_detect_interface", true))
        outbound.put("domain_resolver", "king-bootstrap")
        root.put("dns", defaultDnsConfig("proxy"))
        return root
    }

    private fun defaultDnsConfig(detour: String): JSONObject {
        val bootstrap = JSONObject()
            .put("type", "local")
            .put("tag", "king-bootstrap")
        val encrypted = JSONObject()
            .put("type", "https")
            .put("tag", "king-doh")
            .put("server", "1.1.1.1")
            .put("server_port", 443)
            .put("path", "/dns-query")
            .put("detour", detour)
            .put("tls", JSONObject().put("enabled", true).put("server_name", "cloudflare-dns.com"))
        return JSONObject()
            .put("servers", JSONArray().put(bootstrap).put(encrypted))
            .put("final", "king-doh")
            .put("strategy", "prefer_ipv4")
    }

    private fun parseHysteria2Uri(raw: String): JSONObject {
        val uri = URI(raw)
        val query = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Hysteria 2 URI is missing a server host")
        val port = if (uri.port > 0) uri.port else query["port"]?.toIntOrNull() ?: 443
        if (port !in 1..65535) throw IllegalArgumentException("Hysteria 2 URI has an invalid server port")
        val password = uri.rawUserInfo?.let { decodeCredential(it) }
            ?: query["auth"] ?: query["password"]
            ?: throw IllegalArgumentException("Hysteria 2 URI is missing its password")
        val outbound = JSONObject()
            .put("type", "hysteria2")
            .put("server", host)
            .put("server_port", port)
            .put("password", password)
        val tls = JSONObject()
            .put("enabled", true)
            .put("server_name", query["sni"] ?: query["peer"] ?: host)
            .put("insecure", query["insecure"].isTruthy())
        query["alpn"]?.split(",")?.map { it.trim() }?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { values ->
            tls.put("alpn", JSONArray(values))
        }
        query["pinSHA256"]?.takeIf { it.isNotBlank() }?.let { pin ->
            val decodedPin = try { Base64.decode(pin, Base64.DEFAULT) } catch (error: Exception) {
                throw IllegalArgumentException("Hysteria 2 pinSHA256 is not valid base64", error)
            }
            if (decodedPin.size != 32) throw IllegalArgumentException("Hysteria 2 pinSHA256 must decode to 32 bytes")
            tls.put("certificate_public_key_sha256", JSONArray().put(pin))
        }
        outbound.put("tls", tls)
        val obfsType = query["obfs"]
        val obfsPassword = query["obfs-password"] ?: query["obfs_password"]
        if (!obfsType.isNullOrBlank() || !obfsPassword.isNullOrBlank()) {
            if (obfsType.isNullOrBlank() || obfsPassword.isNullOrBlank()) {
                throw IllegalArgumentException("Hysteria 2 obfs requires both type and password")
            }
            if (obfsType !in setOf("salamander", "gecko")) {
                throw IllegalArgumentException("Unsupported Hysteria 2 obfs type: $obfsType")
            }
            val obfs = JSONObject().put("type", obfsType).put("password", obfsPassword)
            if (obfsType == "gecko") {
                val minPacket = query["obfs_min_packet_size"] ?: query["min_packet_size"]
                val maxPacket = query["obfs_max_packet_size"] ?: query["max_packet_size"]
                minPacket?.let {
                    val parsed = it.toIntOrNull()
                        ?: throw IllegalArgumentException("Hysteria 2 gecko min_packet_size is invalid")
                    if (parsed < 0) throw IllegalArgumentException("Hysteria 2 gecko min_packet_size is out of range")
                    obfs.put("min_packet_size", parsed)
                }
                maxPacket?.let {
                    val parsed = it.toIntOrNull()
                        ?: throw IllegalArgumentException("Hysteria 2 gecko max_packet_size is invalid")
                    if (parsed < 0) throw IllegalArgumentException("Hysteria 2 gecko max_packet_size is out of range")
                    obfs.put("max_packet_size", parsed)
                }
                if (minPacket != null && maxPacket != null &&
                    obfs.optInt("min_packet_size") > obfs.optInt("max_packet_size")) {
                    throw IllegalArgumentException("Hysteria 2 gecko packet size range is inverted")
                }
            }
            outbound.put("obfs", obfs)
        }
        val serverPorts = query["mport"] ?: query["server_ports"]
        serverPorts?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }?.takeIf { it.isNotEmpty() }?.let {
            outbound.remove("server_port")
            outbound.put("server_ports", JSONArray(it))
        }
        (query["hopInterval"] ?: query["hop_interval"])?.takeIf { it.isNotBlank() }?.let {
            outbound.put("hop_interval", it)
        }
        (query["hopIntervalMax"] ?: query["hop_interval_max"])?.takeIf { it.isNotBlank() }?.let {
            outbound.put("hop_interval_max", it)
        }
        (query["up_mbps"] ?: query["upmbps"] ?: query["upMbps"])?.let { rawValue ->
            val value = rawValue.toIntOrNull()
                ?: throw IllegalArgumentException("Hysteria 2 up_mbps is invalid")
            if (value < 0) throw IllegalArgumentException("Hysteria 2 up_mbps is out of range")
            outbound.put("up_mbps", value)
        }
        (query["down_mbps"] ?: query["downmbps"] ?: query["downMbps"])?.let { rawValue ->
            val value = rawValue.toIntOrNull()
                ?: throw IllegalArgumentException("Hysteria 2 down_mbps is invalid")
            if (value < 0) throw IllegalArgumentException("Hysteria 2 down_mbps is out of range")
            outbound.put("down_mbps", value)
        }
        query["network"]?.let { rawNetwork ->
            val network = rawNetwork.lowercase(Locale.ROOT)
            if (network !in setOf("tcp", "udp")) throw IllegalArgumentException("Hysteria 2 network is invalid")
            outbound.put("network", network)
        }
        query["bbr_profile"]?.takeIf { it.isNotBlank() }?.let {
            if (it !in setOf("standard", "conservative", "aggressive")) {
                throw IllegalArgumentException("Hysteria 2 bbr_profile is invalid")
            }
            outbound.put("bbr_profile", it)
        }
        query["brutal_debug"]?.let { outbound.put("brutal_debug", it.isTruthy()) }
        query["disable_chrome_parrot"]?.let { outbound.put("disable_chrome_parrot", it.isTruthy()) }
        return outbound
    }

    private fun parseShadowsocksUri(raw: String): JSONObject {
        val uri = try { URI(raw) } catch (_: Exception) { null }
        val query = parseQuery(uri?.rawQuery ?: raw.substringAfter("?", "").substringBefore("#"))
        var host = uri?.host
        var port = uri?.port ?: -1
        var credentials = uri?.rawUserInfo?.let { decodeBase64OrPlain(it) }
        if (host.isNullOrBlank()) {
            val encoded = raw.substringAfter("://").substringBefore("?").substringBefore("#")
            val decoded = decodeBase64(encoded)
            val at = decoded.lastIndexOf('@')
            if (at <= 0) throw IllegalArgumentException("Invalid Shadowsocks SIP002 URI")
            credentials = decoded.substring(0, at)
            val endpoint = parseHostPort(decoded.substring(at + 1))
            host = endpoint.first
            port = endpoint.second
        }
        if (credentials.isNullOrBlank()) throw IllegalArgumentException("Shadowsocks URI is missing method and password")
        val separator = credentials.indexOf(':')
        if (separator <= 0 || separator == credentials.lastIndex) {
            throw IllegalArgumentException("Invalid Shadowsocks method/password")
        }
        val effectivePort = if (port > 0) port else 8388
        if (effectivePort !in 1..65535) throw IllegalArgumentException("Shadowsocks URI has an invalid server port")
        val outbound = JSONObject()
            .put("type", "shadowsocks")
            .put("server", host)
            .put("server_port", effectivePort)
            .put("method", credentials.substring(0, separator))
            .put("password", credentials.substring(separator + 1))
        query["plugin"]?.let { plugin ->
            val parts = plugin.split(";", limit = 2)
            outbound.put("plugin", parts[0])
            if (parts.size > 1) outbound.put("plugin_opts", parts[1])
        }
        return outbound
    }

    private fun buildWireGuardUri(raw: String): JSONObject {
        val uri = try { URI(raw) } catch (error: Exception) {
            throw IllegalArgumentException("Invalid WireGuard URI", error)
        }
        val query = parseQuery(uri.rawQuery)
        val privateKey = uri.rawUserInfo?.let { decodeCredential(it) }
            ?: throw IllegalArgumentException("WireGuard URI is missing the Interface private key")
        val publicKey = query["publicKey"] ?: query["public_key"] ?: query["publickey"]
            ?: throw IllegalArgumentException("WireGuard URI is missing the Peer publicKey query parameter")
        val address = query["address"]
            ?: throw IllegalArgumentException("WireGuard URI is missing the Interface address query parameter")
        val allowedIps = query["allowedIPs"] ?: query["allowed_ips"] ?: query["allowedips"]
            ?: throw IllegalArgumentException("WireGuard URI is missing the Peer allowedIPs query parameter")
        val host = uri.host?.removePrefix("[")?.removeSuffix("]")?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("WireGuard URI is missing the endpoint host")
        val port = uri.port
        if (port !in 1..65535) throw IllegalArgumentException("WireGuard URI has an invalid endpoint port")
        val endpointHost = if (host.contains(":")) "[$host]" else host
        val config = StringBuilder()
            .append("[Interface]\n")
            .append("PrivateKey = ").append(privateKey).append('\n')
            .append("Address = ").append(address).append('\n')
        query["dns"]?.takeIf { it.isNotBlank() }?.let {
            config.append("DNS = ").append(it).append('\n')
        }
        query["mtu"]?.takeIf { it.isNotBlank() }?.let {
            config.append("MTU = ").append(it).append('\n')
        }
        config.append("[Peer]\n")
            .append("PublicKey = ").append(publicKey).append('\n')
            .append("AllowedIPs = ").append(allowedIps).append('\n')
            .append("Endpoint = ").append(endpointHost).append(':').append(port).append('\n')
        (query["presharedKey"] ?: query["preshared_key"] ?: query["psk"])
            ?.takeIf { it.isNotBlank() }?.let {
                config.append("PresharedKey = ").append(it).append('\n')
            }
        (query["persistentKeepalive"] ?: query["persistent_keepalive"] ?: query["keepalive"])
            ?.takeIf { it.isNotBlank() }?.let {
                config.append("PersistentKeepalive = ").append(it).append('\n')
            }
        return buildWireGuardConfig(config.toString())
    }

    private fun buildWireGuardConfig(raw: String): JSONObject {
        val root = buildSingleOutbound(parseWireGuardConfig(raw))
        var section = ""
        var interfaceDns: List<String> = emptyList()
        raw.lineSequence().forEach { line ->
            val clean = line.substringBefore("#").trim()
            if (clean.isEmpty()) return@forEach
            if (clean.startsWith("[") && clean.endsWith("]")) {
                section = clean.substring(1, clean.length - 1).lowercase(Locale.ROOT)
                return@forEach
            }
            if (section == "interface") {
                val split = clean.indexOf("=")
                if (split > 0 && clean.substring(0, split).trim().equals("dns", true)) {
                    interfaceDns = clean.substring(split + 1).split(",")
                        .map { it.trim() }.filter { it.isNotEmpty() }
                }
            }
        }
        if (interfaceDns.isNotEmpty()) {
            val servers = JSONArray().put(JSONObject()
                .put("type", "local")
                .put("tag", "king-bootstrap"))
            interfaceDns.forEachIndexed { index, value ->
                val endpoint = parseDnsEndpoint(value)
                servers.put(JSONObject()
                    .put("type", "udp")
                    .put("tag", "king-wireguard-dns-$index")
                    .put("server", endpoint.first)
                    .put("server_port", endpoint.second)
                    .put("detour", "proxy"))
            }
            root.put("dns", JSONObject()
                .put("servers", servers)
                .put("final", "king-wireguard-dns-0")
                .put("strategy", "prefer_ipv4"))
        }
        return root
    }

    private fun parseDnsEndpoint(value: String): Pair<String, Int> {
        val text = value.trim()
        if (text.startsWith("[") && text.endsWith("]")) return text.substring(1, text.length - 1) to 53
        if (text.startsWith("[")) return parseHostPort(text)
        val separator = text.lastIndexOf(":")
        if (separator > 0 && separator == text.indexOf(":")) {
            val port = text.substring(separator + 1).toIntOrNull()
            if (port != null && port in 1..65535) return text.substring(0, separator) to port
        }
        return text to 53
    }

    private fun parseWireGuardConfig(raw: String): JSONObject {
        val interfaceValues = linkedMapOf<String, String>()
        val peerValues = mutableListOf<MutableMap<String, String>>()
        var currentPeer: MutableMap<String, String>? = null
        var section = ""
        raw.lineSequence().forEach { line ->
            val clean = line.substringBefore("#").trim()
            if (clean.isEmpty()) return@forEach
            if (clean.startsWith("[") && clean.endsWith("]")) {
                section = clean.substring(1, clean.length - 1).lowercase(Locale.ROOT)
                currentPeer = if (section == "peer") {
                    linkedMapOf<String, String>().also { peerValues.add(it) }
                } else {
                    null
                }
                return@forEach
            }
            val split = clean.indexOf("=")
            if (split <= 0) return@forEach
            val key = clean.substring(0, split).trim().lowercase(Locale.ROOT)
            val value = clean.substring(split + 1).trim()
            when (section) {
                "interface" -> interfaceValues[key] = value
                "peer" -> currentPeer?.set(key, value)
            }
        }
        if (peerValues.isEmpty()) throw IllegalArgumentException("WireGuard profile has no Peer section")
        val privateKey = interfaceValues["privatekey"]
            ?: throw IllegalArgumentException("WireGuard profile is missing Interface PrivateKey")
        requireWireGuardKey(privateKey, "Interface PrivateKey")
        val localAddresses = interfaceValues["address"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
            ?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("WireGuard profile is missing Interface Address")
        val peers = JSONArray()
        peerValues.forEachIndexed { index, values ->
            val endpoint = parseHostPort(values["endpoint"]
                ?: throw IllegalArgumentException("WireGuard Peer ${index + 1} is missing Endpoint"))
            val publicKey = values["publickey"]
                ?: throw IllegalArgumentException("WireGuard Peer ${index + 1} is missing PublicKey")
            requireWireGuardKey(publicKey, "WireGuard Peer ${index + 1} PublicKey")
            val allowedIps = values["allowedips"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
                ?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("WireGuard Peer ${index + 1} is missing AllowedIPs")
            val peer = JSONObject()
                .put("server", endpoint.first)
                .put("server_port", endpoint.second)
                .put("public_key", publicKey)
                .put("allowed_ips", JSONArray(allowedIps))
            values["presharedkey"]?.let {
                requireWireGuardKey(it, "WireGuard Peer ${index + 1} PresharedKey")
                peer.put("pre_shared_key", it)
            }
            values["persistentkeepalive"]?.let {
                val keepalive = it.toIntOrNull()
                    ?: throw IllegalArgumentException("WireGuard Peer ${index + 1} has invalid PersistentKeepalive")
                if (keepalive !in 0..65535) throw IllegalArgumentException("WireGuard Peer ${index + 1} PersistentKeepalive is out of range")
                peer.put("persistent_keepalive_interval", keepalive)
            }
            peers.put(peer)
        }
        val outbound = JSONObject()
            .put("type", "wireguard")
            .put("local_address", JSONArray(localAddresses))
            .put("private_key", privateKey)
            .put("peers", peers)
        interfaceValues["mtu"]?.let {
            val mtu = it.toIntOrNull()
                ?: throw IllegalArgumentException("WireGuard Interface MTU is invalid")
            if (mtu !in 576..9000) throw IllegalArgumentException("WireGuard Interface MTU is out of range")
            outbound.put("mtu", mtu)
        }
        return outbound
    }

    private fun requireWireGuardKey(value: String, label: String) {
        val decoded = try { Base64.decode(value.trim(), Base64.DEFAULT) } catch (error: Exception) {
            throw IllegalArgumentException("$label is not valid base64", error)
        }
        if (decoded.size != 32) throw IllegalArgumentException("$label must decode to 32 bytes")
    }

    private fun parseHostPort(value: String): Pair<String, Int> {
        val text = value.trim()
        if (text.startsWith("[")) {
            val end = text.indexOf(']')
            if (end <= 1 || end + 2 >= text.length || text[end + 1] != ':') {
                throw IllegalArgumentException("Invalid bracketed endpoint")
            }
            val port = text.substring(end + 2).toIntOrNull()
                ?: throw IllegalArgumentException("Invalid endpoint port")
            if (port !in 1..65535) throw IllegalArgumentException("Endpoint port is out of range")
            return text.substring(1, end) to port
        }
        val separator = text.lastIndexOf(':')
        if (separator <= 0 || separator == text.lastIndex) throw IllegalArgumentException("Invalid endpoint")
        val port = text.substring(separator + 1).toIntOrNull()
            ?: throw IllegalArgumentException("Invalid endpoint port")
        if (port !in 1..65535) throw IllegalArgumentException("Endpoint port is out of range")
        return text.substring(0, separator) to port
    }

    private fun parseQuery(raw: String?): Map<String, String> {
        if (raw.isNullOrBlank()) return emptyMap()
        return raw.split("&").mapNotNull { part ->
            if (part.isBlank()) return@mapNotNull null
            val key = decodeQuery(part.substringBefore("="))
            val value = if (part.contains("=")) decodeQuery(part.substringAfter("=")) else ""
            key to value
        }.toMap()
    }

    private fun decodeQuery(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())

    private fun decodeCredential(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())

    private fun decodeBase64OrPlain(value: String): String {
        if (value.contains(":")) return decodeCredential(value)
        return decodeBase64(value)
    }

    private fun decodeBase64(value: String): String {
        val normalized = value.replace('-', '+').replace('_', '/')
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        val bytes = try { Base64.decode(padded, Base64.DEFAULT) } catch (_: IllegalArgumentException) {
            Base64.decode(value.trim(), Base64.URL_SAFE or Base64.NO_WRAP)
        }
        return String(bytes, StandardCharsets.UTF_8)
    }

    private fun String?.isTruthy(): Boolean =
        this.equals("1", true) || this.equals("true", true) || this.equals("yes", true)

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
