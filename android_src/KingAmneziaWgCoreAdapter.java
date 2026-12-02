package com.kingvpn.king_vpn;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.amnezia.awg.config.Config;

import java.io.BufferedReader;
import java.io.StringReader;

/**
 * AmneziaWG userspace adapter using the upstream low-level JNI entry points.
 * It consumes only a duplicated descriptor; KING remains the sole VpnService/TUN owner.
 */
final class KingAmneziaWgCoreAdapter implements KingCoreAdapter {
    private static final String TAG = "KingAmneziaWg";
    private final VpnService service;
        private volatile int handle = -1;

    KingAmneziaWgCoreAdapter(VpnService service) {
        if (service == null) throw new IllegalArgumentException("VPN service is required");
        this.service = service;
        // The upstream constructor loads libwg-go; it does not start its own VPN service.
        new org.amnezia.awg.backend.GoBackend(service);
    }

    @Override
    public String id() { return "amneziawg"; }

    @Override
    public boolean isRunning() {
        final int current = handle;
        if (current < 0) return false;
        try {
            return org.amnezia.awg.GoBackend.awgGetConfig(current) != null;
        } catch (Throwable error) {
            throw new IllegalStateException("AmneziaWG state query failed", error);
        }
    }

    @Override
    public synchronized boolean start(KingCoreSession session, int tunFd) {
        if (!"amneziawg".equals(session.coreId)) {
            throw new IllegalArgumentException("AmneziaWG adapter received core " + session.coreId);
        }
        if (handle >= 0) stop();
        ParcelFileDescriptor duplicate = null;
        try {
            Config config = Config.parse(new BufferedReader(new StringReader(session.config)));
            String userspaceConfig = config.toAwgUserspaceString();
            duplicate = KingTunCoordinator.duplicateForCore(tunFd);
            int ownedFd = duplicate.detachFd();
            duplicate = null;

            // awgTurnOn adopts and closes the duplicated descriptor on teardown.
            int started = org.amnezia.awg.GoBackend.awgTurnOn("kingawg", ownedFd, userspaceConfig);
            if (started < 0) {
                Log.e(TAG, "AmneziaWG userspace runtime refused the configuration");
                return false;
            }
            handle = started;

            // Match the upstream Android backend's socket-protection contract.
            int socket4 = org.amnezia.awg.GoBackend.awgGetSocketV4(started);
            int socket6 = org.amnezia.awg.GoBackend.awgGetSocketV6(started);
            boolean protectedAny = false;
            if (socket4 >= 0) {
                if (!service.protect(socket4)) {
                    Log.e(TAG, "VpnService.protect failed for AmneziaWG IPv4 socket");
                    stop();
                    return false;
                }
                protectedAny = true;
            }
            if (socket6 >= 0) {
                if (!service.protect(socket6)) {
                    Log.e(TAG, "VpnService.protect failed for AmneziaWG IPv6 socket");
                    stop();
                    return false;
                }
                protectedAny = true;
            }
            if (!protectedAny) {
                Log.e(TAG, "AmneziaWG did not expose a protectable underlay socket");
                stop();
                return false;
            }
            return isRunning();
        } catch (Throwable error) {
            Log.e(TAG, "AmneziaWG start failed", error);
            if (handle >= 0) {
                try { stop(); } catch (Throwable cleanupError) { error.addSuppressed(cleanupError); }
            }
            return false;
        } finally {
            if (duplicate != null) {
                try { duplicate.close(); } catch (Exception ignored) {}
            }
        }
    }

    @Override
    public synchronized void stop() {
        final int current = handle;
        if (current < 0) return;
        try {
            org.amnezia.awg.GoBackend.awgTurnOff(current);
            handle = -1;
        } catch (Throwable error) {
            Log.e(TAG, "AmneziaWG stop failed; retaining runtime handle", error);
            if (error instanceof RuntimeException) throw (RuntimeException) error;
            if (error instanceof Error) throw (Error) error;
            throw new IllegalStateException("AmneziaWG stop failed", error);
        }
    }
}
