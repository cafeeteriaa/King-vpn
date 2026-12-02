package com.kingvpn.king_vpn

import android.util.Log
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.SystemProxyStatus

internal class KingSingBoxCommandServerHandler(
    private val onServiceStop: () -> Unit,
) : CommandServerHandler {
    override fun serviceStop() = onServiceStop()
    override fun serviceReload() {}
    override fun getSystemProxyStatus(): SystemProxyStatus? = SystemProxyStatus()
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String) {
        Log.d("KingSingBox", message)
    }
    override fun connectSSHAgent(): Int = -1
}
