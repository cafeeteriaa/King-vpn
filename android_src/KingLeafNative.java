package com.kingvpn.king_vpn;

import android.net.VpnService;

import java.lang.ref.WeakReference;

/** JNI entry points for the pinned Apache-2.0 Leaf FFI build. */
final class KingLeafNative {
    static {
        System.loadLibrary("leaf");
        System.loadLibrary("king_leaf_jni");
    }

    private static volatile WeakReference<VpnService> vpnService = new WeakReference<>(null);

    private KingLeafNative() {}

    static void setVpnService(VpnService service) {
        vpnService = new WeakReference<>(service);
    }

    /** Called by Leaf's Android protect-socket callback on its native worker threads. */
    public static boolean protectSocket(int fd) {
        VpnService service = vpnService.get();
        return service != null && service.protect(fd);
    }

    static native void setProtectSocketCallback(String methodName);

    static native int run(int runtimeId, String config, int tunFd);
    static native boolean isRunning(int runtimeId);
    static native boolean shutdown(int runtimeId);
}
