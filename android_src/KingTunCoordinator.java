package com.kingvpn.king_vpn;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.IOException;

/**
 * Single implementation of the Android TUN Builder policy shared by all core adapters.
 * The owning VpnService remains responsible for permission, descriptor lifetime,
 * serialization and handing the resulting FD to exactly one active core.
 */
public final class KingTunCoordinator {
    private static final String TAG = "KingTunCoordinator";
    private static final String IPV4_ADDRESS = "26.26.26.1";
    private static final String IPV6_ADDRESS = "fd00:1:fd00:1:fd00:1:fd00:1";

    private KingTunCoordinator() {
        throw new AssertionError("no instances");
    }

    /**
     * Duplicate the service-owned TUN descriptor for a native runtime that needs
     * an independently-owned file descriptor (for example libbox OpenTun).
     *
     * The returned descriptor belongs to the adapter and must be closed only after
     * that runtime has confirmed shutdown. The original descriptor remains owned
     * by KingVpnService and must never be closed by an adapter.
     */
    public static ParcelFileDescriptor duplicateForCore(int tunFd) throws IOException {
        if (tunFd < 0) throw new IllegalArgumentException("valid service-owned TUN fd is required");
        return ParcelFileDescriptor.fromFd(tunFd);
    }

    static ParcelFileDescriptor establish(VpnService owner, String session, int mtu) {
        if (owner == null) throw new IllegalArgumentException("VPN service owner is required");
        if (mtu < 576 || mtu > 9000) throw new IllegalArgumentException("invalid TUN MTU: " + mtu);

        VpnService.Builder builder = owner.new Builder();
        builder.setSession(session == null || session.isEmpty() ? "King VPN" : session);
        builder.setMtu(mtu);
        builder.addAddress(IPV4_ADDRESS, 30);
        // Android system DNS packets are routed into this TUN as well. These are fallback
        // resolvers only; per-profile DNS in the selected core remains authoritative.
        builder.addDnsServer("1.1.1.1");
        builder.addDnsServer("8.8.8.8");
        try {
            builder.addAddress(IPV6_ADDRESS, 126);
            builder.addRoute("::", 0);
            builder.addDnsServer("2606:4700:4700::1111");
            builder.addDnsServer("2001:4860:4860::8888");
        } catch (Exception e) {
            Log.w(TAG, "IPv6 TUN route/DNS is unavailable; retaining IPv4", e);
        }
        builder.addRoute("0.0.0.0", 0);
        // Do not exclude the app itself: only the core's outbound sockets are protected.
        return builder.establish();
    }
}
