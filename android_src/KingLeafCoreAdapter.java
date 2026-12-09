package com.kingvpn.king_vpn;

import android.os.ParcelFileDescriptor;
import android.net.VpnService;
import android.util.Log;

import java.io.IOException;

/**
 * Leaf userspace adapter. The Rust FFI duplicates the supplied descriptor, so
 * this adapter retains its own PFD until the runtime thread has fully exited.
 */
final class KingLeafCoreAdapter implements KingCoreAdapter {
    private static final String TAG = "KingLeafCore";
    private static final int RUNTIME_ID = 73;
    private static final long START_TIMEOUT_MS = 8000L;
    private static final long STOP_TIMEOUT_MS = 8000L;

    private final VpnService owner;
    private volatile Thread runtimeThread;
    private volatile ParcelFileDescriptor tunDescriptor;
    private volatile int exitCode = Integer.MIN_VALUE;

    KingLeafCoreAdapter(VpnService owner) { this.owner = owner; }

    @Override
    public String id() { return "nthlink"; }

    @Override
    public boolean isRunning() {
        Thread thread = runtimeThread;
        return (thread != null && thread.isAlive()) || KingLeafNative.isRunning(RUNTIME_ID);
    }

    @Override
    public synchronized boolean start(KingCoreSession session, int tunFd) {
        if (!"nthlink".equals(session.coreId)) {
            throw new IllegalArgumentException("Leaf adapter received core " + session.coreId);
        }
        if (runtimeThread != null) {
            if (runtimeThread.isAlive() || KingLeafNative.isRunning(RUNTIME_ID)) {
                stop();
            } else {
                // A runtime may have exited between watchdog checks. Reclaim its
                // retained duplicate before replacing the descriptor on restart.
                runtimeThread = null;
                closeOwnedTun();
                KingLeafNative.setVpnService(null);
            }
        } else {
            if (KingLeafNative.isRunning(RUNTIME_ID)) {
                throw new IllegalStateException("Leaf reports a running runtime without an owning thread");
            }
            closeOwnedTun();
            KingLeafNative.setVpnService(null);
        }
        KingLeafNative.setVpnService(owner);
        KingLeafNative.setProtectSocketCallback("protectSocket");

        ParcelFileDescriptor duplicate = null;
        try {
            duplicate = KingTunCoordinator.duplicateForCore(tunFd);
            final ParcelFileDescriptor retained = duplicate;
            tunDescriptor = duplicate;
            exitCode = Integer.MIN_VALUE;
            Thread thread = new Thread(() -> {
                try {
                    exitCode = KingLeafNative.run(RUNTIME_ID, session.config, retained.getFd());
                } catch (Throwable error) {
                    Log.e(TAG, "Leaf native runtime thread failed", error);
                    exitCode = -1;
                }
            }, "KingLeafRuntime");
            runtimeThread = thread;
            thread.start();

            long deadline = System.currentTimeMillis() + START_TIMEOUT_MS;
            while (System.currentTimeMillis() < deadline) {
                if (KingLeafNative.isRunning(RUNTIME_ID)) return true;
                if (!thread.isAlive()) {
                    closeOwnedTun();
                    runtimeThread = null;
                    Log.e(TAG, "Leaf exited during startup with code " + exitCode);
                    return false;
                }
                try { Thread.sleep(50L); } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted while starting Leaf", interrupted);
                }
            }
            throw new IllegalStateException("Leaf did not report a running runtime before timeout");
        } catch (Throwable error) {
            Log.e(TAG, "Leaf start failed", error);
            // A returned Java worker is not, by itself, proof that native Leaf released
            // the duplicated TUN. Query native state as well and route every uncertain
            // case through stop(), which retains the descriptor unless shutdown is proven.
            final Thread failedThread = runtimeThread;
            boolean nativeMayStillBeRunning = true;
            try {
                nativeMayStillBeRunning = KingLeafNative.isRunning(RUNTIME_ID);
            } catch (Throwable stateError) {
                error.addSuppressed(stateError);
                // Keep the fail-safe default: an unreadable native state is uncertain.
            }
            if ((failedThread != null && failedThread.isAlive()) || nativeMayStillBeRunning) {
                try { stop(); } catch (Throwable stopError) { error.addSuppressed(stopError); }
            } else {
                closeOwnedTun();
                runtimeThread = null;
                KingLeafNative.setVpnService(null);
            }
            return false;
        } finally {
            if (duplicate != null && tunDescriptor != duplicate) {
                try { duplicate.close(); } catch (IOException ignored) {}
            }
        }
    }

    @Override
    public synchronized void stop() {
        Thread thread = runtimeThread;
        if (thread == null) {
            if (KingLeafNative.isRunning(RUNTIME_ID)) {
                if (!KingLeafNative.shutdown(RUNTIME_ID) || KingLeafNative.isRunning(RUNTIME_ID)) {
                    throw new IllegalStateException("Leaf runtime state is uncertain; retaining TUN descriptor");
                }
            }
            closeOwnedTun();
            KingLeafNative.setVpnService(null);
            return;
        }
        if (KingLeafNative.isRunning(RUNTIME_ID) && !KingLeafNative.shutdown(RUNTIME_ID)) {
            throw new IllegalStateException("Leaf rejected the shutdown request");
        }
        if (thread != Thread.currentThread()) {
            try { thread.join(STOP_TIMEOUT_MS); } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while stopping Leaf", interrupted);
            }
        }
        if (thread.isAlive() || KingLeafNative.isRunning(RUNTIME_ID)) {
            throw new IllegalStateException("Leaf runtime has not confirmed shutdown; retaining TUN descriptor");
        }
        runtimeThread = null;
        closeOwnedTun();
        KingLeafNative.setVpnService(null);
    }

    private synchronized void closeOwnedTun() {
        ParcelFileDescriptor descriptor = tunDescriptor;
        tunDescriptor = null;
        if (descriptor != null) {
            try { descriptor.close(); } catch (IOException error) {
                Log.w(TAG, "Could not close Leaf's duplicated TUN descriptor", error);
            }
        }
    }
}
