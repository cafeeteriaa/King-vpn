package com.kingvpn.king_vpn

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import java.io.IOException
import java.net.InetSocketAddress
import java.net.UnknownHostException
import java.net.NetworkInterface as JavaNetworkInterface
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap

/** Android platform bridge; TUN creation remains owned by KingVpnService. */
internal class KingSingBoxPlatformInterface(
    private val service: VpnService,
    private val tunFd: Int,
) : PlatformInterface {
    private val connectivity = service.getSystemService(ConnectivityManager::class.java)
    private val descriptors = Collections.synchronizedList(mutableListOf<ParcelFileDescriptor>())
    private val callbacks = ConcurrentHashMap<InterfaceUpdateListener, ConnectivityManager.NetworkCallback>()

    private val localDnsTransport = object : LocalDNSTransport {
        override fun raw(): Boolean = false

        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            ctx.errorCode(2)
        }

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            try {
                val selected = underlyingNetwork()
                if (selected == null) {
                    ctx.errorCode(2)
                    return
                }
                val addresses = selected.getAllByName(domain)
                if (addresses.isEmpty()) ctx.errorCode(3)
                else ctx.success(addresses.joinToString("\n") { it.hostAddress ?: "" })
            } catch (_: UnknownHostException) {
                ctx.errorCode(3)
            } catch (_: Exception) {
                ctx.errorCode(2)
            }
        }
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        if (!service.protect(fd)) throw IOException("VpnService.protect failed for sing-box underlay socket")
    }

    override fun openTun(options: TunOptions): Int {
        val duplicate = KingTunCoordinator.duplicateForCore(tunFd)
        descriptors.add(duplicate)
        return duplicate.fd
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val owner = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = connectivity.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
            if (uid == Process.INVALID_UID) throw IOException("Connection owner not found")
            ConnectionOwner().also { it.userId = uid }
        } else {
            Libbox.findConnectionOwner(ipProtocol, sourceAddress, sourcePort, destinationAddress, destinationPort)
        }
        val packages = service.packageManager.getPackagesForUid(owner.userId)
        owner.userName = packages?.firstOrNull() ?: ""
        owner.setAndroidPackageNames(KingStringArray(packages?.toList() ?: emptyList()))
        return owner
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = notifyDefaultInterface(listener)
            override fun onLost(network: Network) = notifyDefaultInterface(listener)
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                notifyDefaultInterface(listener)
        }
        callbacks[listener] = callback
        connectivity.registerDefaultNetworkCallback(callback)
        notifyDefaultInterface(listener)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        callbacks.remove(listener)?.let {
            try { connectivity.unregisterNetworkCallback(it) } catch (_: Exception) {}
        }
    }

    private fun notifyDefaultInterface(listener: InterfaceUpdateListener) {
        val network = underlyingNetwork() ?: return
        val properties = connectivity.getLinkProperties(network) ?: return
        val index = try { JavaNetworkInterface.getByName(properties.interfaceName)?.index ?: 0 } catch (_: Exception) { 0 }
        val capabilities = connectivity.getNetworkCapabilities(network)
        val expensive = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val name = properties.interfaceName ?: ""
        listener.updateDefaultInterface(name, index, expensive, false)
        listener.updateNetworkPath(name)
    }

    private fun underlyingNetwork(): Network? =
        connectivity.allNetworks.firstOrNull { candidate ->
            val capabilities = connectivity.getNetworkCapabilities(candidate)
            capabilities != null && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }

    override fun localDNSTransport(): LocalDNSTransport = localDnsTransport

    override fun getInterfaces(): NetworkInterfaceIterator {
        val interfaces = mutableListOf<LibboxNetworkInterface>()
        val javaInterfaces = try { Collections.list(JavaNetworkInterface.getNetworkInterfaces()) } catch (_: Exception) { emptyList() }
        for (network in connectivity.allNetworks) {
            val properties = connectivity.getLinkProperties(network) ?: continue
            val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            val javaInterface = javaInterfaces.firstOrNull { it.name == properties.interfaceName } ?: continue
            val item = LibboxNetworkInterface()
            item.name = properties.interfaceName ?: continue
            item.index = javaInterface.index
            item.mtu = try { javaInterface.mtu } catch (_: Exception) { 1500 }
            item.addresses = KingStringArray(properties.linkAddresses.map { "${it.address.hostAddress}/${it.prefixLength}" })
            item.flags = if (runCatching { javaInterface.isUp }.getOrDefault(false)) OsConstants.IFF_UP else 0
            item.type = when {
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            item.dnsServer = KingStringArray(properties.dnsServers.mapNotNull { it.hostAddress })
            item.dnsSearchDomain = KingStringArray(properties.domains?.split(" ")?.filter { it.isNotBlank() } ?: emptyList())
            item.gateway = KingStringArray(properties.routes
                .filter { it.destination.prefixLength == 0 }
                .mapNotNull { it.gateway?.hostAddress })
            item.metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            interfaces.add(item)
        }
        return KingInterfaceArray(interfaces.iterator())
    }

    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false

    // Optional libbox PlatformInterface operations are deliberately explicit.
    // KING VPN does not advertise shell, bridge, auto-redirect or neighbor services.
    override fun clearDNSCache() = Unit

    override fun readWIFIState(): io.nekohasekai.libbox.WIFIState? = null

    override fun sendNotification(notification: io.nekohasekai.libbox.Notification) = Unit

    override fun cancelNotification(identifier: String, typeID: Int) = Unit

    override fun registerMyInterface(name: String) = Unit

    override fun startNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener) = Unit

    override fun closeNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener) = Unit

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() = Unit

    override fun openShellSession(
        user: io.nekohasekai.libbox.PlatformUser,
        command: String,
        environ: StringIterator,
        term: String,
        rows: Int,
        cols: Int,
    ): io.nekohasekai.libbox.ShellSession {
        throw UnsupportedOperationException("Platform shell is not provided by KING VPN")
    }

    override fun lookupUser(username: String): io.nekohasekai.libbox.PlatformUser {
        throw UnsupportedOperationException("Platform user lookup is not provided by KING VPN")
    }

    override fun lookupSFTPServer(): String {
        throw UnsupportedOperationException("SFTP server lookup is not provided by KING VPN")
    }

    override fun readSystemSSHHostKey(): String {
        throw UnsupportedOperationException("System SSH host keys are not provided by KING VPN")
    }

    override fun tailscaleHostname(): String = ""

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: io.nekohasekai.libbox.BridgeOptions): io.nekohasekai.libbox.BridgeSession {
        throw UnsupportedOperationException("Platform bridge is not provided by KING VPN")
    }

    override fun usePlatformAutoRedirect(): Boolean = false

    override fun createAutoRedirect(
        options: ByteArray,
        handler: io.nekohasekai.libbox.AutoRedirectHandler,
    ): io.nekohasekai.libbox.AutoRedirectSession {
        throw UnsupportedOperationException("Platform auto-redirect is not provided by KING VPN")
    }

    fun closeTunDescriptors() {
        // Network callbacks are registered with ConnectivityManager and can outlive
        // the command server unless explicitly unregistered during every stop path.
        callbacks.keys.toList().forEach { listener ->
            try {
                closeDefaultInterfaceMonitor(listener)
            } catch (error: Exception) {
                android.util.Log.w("KingSingBox", "Could not unregister default-network callback", error)
            }
        }
        synchronized(descriptors) {
            descriptors.forEach { descriptor ->
                try { descriptor.close() } catch (_: IOException) {}
            }
            descriptors.clear()
        }
    }

    private class KingInterfaceArray(private val iterator: Iterator<LibboxNetworkInterface>) : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): LibboxNetworkInterface = iterator.next()
    }

    private class KingStringArray(private val values: List<String>) : StringIterator {
        private val iterator = values.iterator()
        override fun len(): Int = values.size
        override fun hasNext(): Boolean = iterator.hasNext()
        override fun next(): String = iterator.next()
    }
}
