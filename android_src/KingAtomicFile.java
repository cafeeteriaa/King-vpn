package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;

/** Replaces a file with a fully written temp file. Shared by every store that persists data. */
final class KingAtomicFile {

    private KingAtomicFile() {}

    /**
     * Single rename over the target, atomic on POSIX. Some platforms refuse to replace on rename; only then is
     * the original removed first, and that fallback is not atomic. The temp file is removed on failure.
     */
    static void replace(File tmp, File target) throws IOException {
        if (tmp.renameTo(target)) return;
        if (target.exists() && !target.delete()) {
            tmp.delete();
            throw new IOException("cannot replace file");
        }
        if (!tmp.renameTo(target)) {
            tmp.delete();
            throw new IOException("cannot move file into place");
        }
    }
}
