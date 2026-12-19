package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;

/** Replaces a file with a fully written temp file. Shared by every store that persists data. */
final class KingAtomicFile {

    private KingAtomicFile() {}

    /**
     * Prefer a single rename over the target (atomic on POSIX). If the platform refuses replacement,
     * move the old target to a recoverable backup before installing the new file. If installation
     * fails, restore the backup; if restoration also fails, preserve the backup and report its path.
     */
    static synchronized void replace(File tmp, File target) throws IOException {
        if (tmp == null || target == null || tmp.equals(target)) {
            throw new IOException("invalid atomic replacement paths");
        }
        recoverBackup(target);
        if (tmp.renameTo(target)) {
            return;
        }
        if (!target.exists()) {
            tmp.delete();
            throw new IOException("cannot move file into place");
        }

        File backup = new File(target.getPath() + ".bak");
        if (backup.exists()) {
            throw new IOException("replacement backup already exists: " + backup.getName());
        }
        if (!target.renameTo(backup)) {
            throw new IOException("cannot preserve existing file before replacement");
        }
        if (tmp.renameTo(target)) {
            // The new target is installed. A stale backup is harmless if cleanup is denied.
            backup.delete();
            return;
        }

        if (backup.renameTo(target)) {
            tmp.delete();
            throw new IOException("cannot install replacement; previous file restored");
        }
        // Keep both the staged new file and the previous file's backup for manual/retry recovery.
        throw new IOException("replacement and rollback failed; previous file preserved as " + backup.getName());
    }

    /**
     * Recover a replacement interrupted after the old target was moved aside.
     * A present target is a complete staged file (rename is the commit point), so
     * its leftover backup can be retired. If target is absent, restore the backup
     * before attempting another replacement.
     */
    static synchronized void recoverBackup(File target) throws IOException {
        if (target == null) {
            throw new IOException("invalid recovery target");
        }
        File backup = new File(target.getPath() + ".bak");
        if (!backup.exists()) {
            return;
        }
        if (target.exists()) {
            File archive = new File(target.getPath() + ".bak.recovered." + System.nanoTime());
            if (!backup.renameTo(archive)) {
                throw new IOException("cannot preserve stale replacement backup: " + backup.getName());
            }
            return;
        }
        if (!backup.renameTo(target)) {
            throw new IOException("cannot restore replacement backup: " + backup.getName());
        }
    }
}
