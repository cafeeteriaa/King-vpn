package com.kingvpn.king_vpn;

/** JNI entry points for the pinned Apache-2.0 Leaf FFI build. */
final class KingLeafNative {
    static {
        System.loadLibrary("leaf");
        System.loadLibrary("king_leaf_jni");
    }

    private KingLeafNative() {}

    static native int run(int runtimeId, String config, int tunFd);
    static native boolean isRunning(int runtimeId);
    static native boolean shutdown(int runtimeId);
}
