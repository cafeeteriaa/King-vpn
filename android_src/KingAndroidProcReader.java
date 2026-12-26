package com.kingvpn.king_vpn;

import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.IOException;

/**
 * Android-only procfs reader. Kept separate from the pure-Java telemetry parser
 * so JVM tests can inject deterministic file and symlink fixtures.
 */
public final class KingAndroidProcReader implements KingProcessTelemetry.Reader {
    public static final KingAndroidProcReader INSTANCE = new KingAndroidProcReader();

    private KingAndroidProcReader() {}

    @Override public String read(String path) throws IOException {
        return KingProcessTelemetry.SYSTEM_READER.read(path);
    }

    @Override public String[] list(String path) throws IOException {
        return KingProcessTelemetry.SYSTEM_READER.list(path);
    }

    @Override public String readLink(String path) throws IOException {
        try {
            return Os.readlink(path);
        } catch (ErrnoException e) {
            if (e.errno == OsConstants.ENOENT || e.errno == OsConstants.EBADF) return null;
            throw new IOException("proc descriptor link unavailable", e);
        }
    }
}
