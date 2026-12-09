package com.kingvpn.king_vpn;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One-way migration from a plain registry file to the encrypted store. Order: encrypt, verify the
 * encrypted copy decrypts to the same records, write a state marker with counts only, then overwrite
 * and delete the plain file. Any failure before the verification leaves the plain file untouched.
 * Re-running is safe: a finished migration is recognised and only leftover plain data is removed.
 * Reports contain counts and status, never identifiers, configs or keys.
 */
public final class KingStorageMigration {

    public enum Status { NOTHING_TO_MIGRATE, MIGRATED, ALREADY_DONE, FAILED }

    public static final class Report {
        public final Status status;
        public final int records;
        public final int skipped;
        public final String reason;

        Report(Status status, int records, int skipped, String reason) {
            this.status = status;
            this.records = records;
            this.skipped = skipped;
            this.reason = reason;
        }

        @Override
        public String toString() {
            return "migration status=" + status + " records=" + records + " skipped=" + skipped
                    + (reason == null ? "" : " reason=" + reason);
        }
    }

    private static final String STATE_PREFIX = "KING-MIGRATION v1 DONE records=";

    private KingStorageMigration() {}

    public static Report migrate(File plainRegistry, KingEncryptedConfigStore store, File stateFile) {
        try {
            if (stateFile.exists() && store.exists()) {
                String text = store.load();
                int[] skipped = new int[1];
                KingResourceRegistry check = KingResourceRegistry.parse(text, skipped);
                int recorded = readRecorded(stateFile);
                if (check.stats().total != recorded) {
                    return new Report(Status.FAILED, 0, 0, "state does not match encrypted data");
                }
                if (plainRegistry.exists()) {
                    secureDelete(plainRegistry);
                }
                return new Report(Status.ALREADY_DONE, recorded, 0, null);
            }
            if (!plainRegistry.exists()) {
                return new Report(Status.NOTHING_TO_MIGRATE, 0, 0, null);
            }
            int[] skipped = new int[1];
            KingResourceRegistry plain = KingResourceRegistry.load(plainRegistry, skipped);
            String text = plain.serialize();
            int records = plain.stats().total;
            store.save(text);
            String back = store.load();
            if (!back.equals(text)) {
                return new Report(Status.FAILED, 0, 0, "decrypted copy differs");
            }
            int[] verifySkipped = new int[1];
            KingResourceRegistry verified = KingResourceRegistry.parse(back, verifySkipped);
            if (verified.stats().total != records || verifySkipped[0] != 0) {
                return new Report(Status.FAILED, 0, 0, "record count mismatch after decrypt");
            }
            writeState(stateFile, records);
            secureDelete(plainRegistry);
            return new Report(Status.MIGRATED, records, skipped[0], null);
        } catch (IOException e) {
            return new Report(Status.FAILED, 0, 0, "file error");
        } catch (KingStorageException e) {
            return new Report(Status.FAILED, 0, 0, e.getMessage());
        } catch (RuntimeException e) {
            return new Report(Status.FAILED, 0, 0, "unexpected data");
        }
    }

    private static void writeState(File stateFile, int records) throws IOException {
        File tmp = new File(stateFile.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write((STATE_PREFIX + records + "\n").getBytes(StandardCharsets.US_ASCII));
            out.getFD().sync();
        }
        KingAtomicFile.replace(tmp, stateFile);
    }

    private static int readRecorded(File stateFile) throws IOException, KingStorageException {
        String line = new String(java.nio.file.Files.readAllBytes(stateFile.toPath()), StandardCharsets.US_ASCII).trim();
        if (!line.startsWith(STATE_PREFIX)) throw new KingStorageException("unknown migration state");
        try {
            return Integer.parseInt(line.substring(STATE_PREFIX.length()));
        } catch (NumberFormatException e) {
            throw new KingStorageException("unknown migration state");
        }
    }

    /** Overwrites the file with zeros before deleting it, so the plaintext does not linger in freed blocks. */
    static void secureDelete(File f) throws IOException {
        if (!f.exists()) return;
        long len = f.length();
        try (RandomAccessFile raf = new RandomAccessFile(f, "rw")) {
            byte[] zeros = new byte[8192];
            long left = len;
            raf.seek(0);
            while (left > 0) {
                int n = (int) Math.min(zeros.length, left);
                raf.write(zeros, 0, n);
                left -= n;
            }
            raf.getFD().sync();
        }
        if (!f.delete()) throw new IOException("cannot delete plain file");
    }
}
