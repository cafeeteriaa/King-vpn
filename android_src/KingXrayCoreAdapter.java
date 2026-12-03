package com.kingvpn.king_vpn;

import android.app.Service;

import org.kingvpn.xray.go.Seq;

import dev.amirzr.flutter_v2ray_client.v2ray.core.V2rayCoreManager;
import dev.amirzr.flutter_v2ray_client.v2ray.interfaces.V2rayServicesListener;
import dev.amirzr.flutter_v2ray_client.v2ray.utils.V2rayConfig;

/**
 * Xray/libv2ray implementation behind the KING core boundary.
 * This adapter never creates a VPN service or a TUN descriptor; both remain owned
 * by KingVpnService and are passed in by the single service lifecycle.
 */
final class KingXrayCoreAdapter implements KingCoreAdapter {
    private static final Object WIRE_LOCK = new Object();
    private static volatile boolean wired;
    private final V2rayCoreManager manager = V2rayCoreManager.getInstance();
    private final Service service;
    private final V2rayServicesListener listener;

    KingXrayCoreAdapter(Service service, V2rayServicesListener listener) {
        if (service == null || listener == null) throw new IllegalArgumentException("service and listener are required");
        this.service = service;
        this.listener = listener;
    }

    void wireOnce() {
        synchronized (WIRE_LOCK) {
            if (wired) return;
            manager.setUpListener(service);
            wired = true;
        }
    }

    void refreshListener() {
        // Rebind the current VpnService after Android recreates the service.
        // The gomobile bridge uses this context for native socket protection.
        Seq.setContext(service);
        // Do not call setUpListener here: it rebuilds the native controller.
        manager.v2rayServicesListener = listener;
    }

    @Override
    public String id() { return "xray"; }

    @Override
    public boolean isRunning() {
        return manager.isV2rayCoreRunning();
    }

    @Override
    public boolean start(KingCoreSession session, int tunFd) {
        V2rayConfig config = new V2rayConfig();
        config.V2RAY_FULL_JSON_CONFIG = session.config;
        config.REMARK = session.remark;
        config.CONNECTED_V2RAY_SERVER_ADDRESS = session.serverAddress;
        config.CONNECTED_V2RAY_SERVER_PORT = session.serverPort;
        config.APPLICATION_NAME = "King VPN";
        config.NOTIFICATION_DISCONNECT_BUTTON_NAME = "قطع";
        config.ENABLE_TRAFFIC_STATICS = true;
        return manager.startCore(config, tunFd);
    }

    @Override
    public void stop() {
        try {
            manager.stopCore();
        } finally {
            // Do not retain a destroyed Service through gomobile's static context.
            Seq.setContext(service.getApplicationContext());
        }
    }
}
