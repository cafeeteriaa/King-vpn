package com.kingvpn.king_vpn;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Encrypted file store for config text. The file is "KSEC1" plus one sealed block. The label
 * (file name and version) is bound as associated data, so a block copied to another file fails to open.
 * A write goes to a temp file, is decrypted and compared there, and only then replaces the original.
 * The replace is a single rename (atomic on POSIX). A failed open or failed verification never deletes
 * the original file.
 */
public final class KingEncryptedConfigStore {

    private static final byte[] MAGIC = "KSEC1\n".getBytes(StandardCharsets.US_ASCII);
    private final File file;
    private final KingEncryptionProvider crypto;
    private final byte[] aad;

    public KingEncryptedConfigStore(File file, KingEncryptionProvider crypto, String label) {
        if (file == null || crypto == null || label == null || label.isEmpty()) {
            throw new IllegalArgumentException("file, crypto and label are required");
        }
        this.file = file;
        this.crypto = crypto;
        this.aad = ("king-config|" + label).getBytes(StandardCharsets.UTF_8);
    }

    public boolean exists() {
        return file.exists();
    }

    public File file() {
        return file;
    }

    public void save(String text) throws IOException, KingStorageException {
        if (text == null) throw new KingStorageException("nothing to store");
        byte[] sealed = crypto.seal(text.getBytes(StandardCharsets.UTF_8), aad);
        File tmp = new File(file.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(MAGIC);
            out.write(sealed);
            out.flush();
            out.getFD().sync();
        }
        // Verify the temp copy before it can replace the original.
        String back;
        try {
            back = decode(tmp);
        } catch (IOException | KingStorageException e) {
            tmp.delete();
            throw new KingStorageException("written copy failed verification");
        }
        if (!back.equals(text)) {
            tmp.delete();
            throw new KingStorageException("written copy failed verification");
        }
        KingAtomicFile.replace(tmp, file);
    }

    public String load() throws IOException, KingStorageException {
        if (!file.exists()) throw new KingStorageException("encrypted file missing");
        return decode(file);
    }

    private String decode(File f) throws IOException, KingStorageException {
        byte[] all = readAll(f);
        if (all.length < MAGIC.length) throw new KingStorageException("integrity check failed");
        for (int i = 0; i < MAGIC.length; i++) {
            if (all[i] != MAGIC[i]) throw new KingStorageException("integrity check failed");
        }
        byte[] sealed = java.util.Arrays.copyOfRange(all, MAGIC.length, all.length);
        byte[] plain = crypto.open(sealed, aad);
        return new String(plain, StandardCharsets.UTF_8);
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }
}
