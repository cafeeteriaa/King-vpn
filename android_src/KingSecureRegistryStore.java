package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;
import java.security.SecureRandom;

import javax.crypto.SecretKey;

/**
 * The production gateway for the resource registry. It is the only writer of registry data: there is no
 * plaintext write path here, and open() runs the one-way migration from a legacy plain file.
 *
 * Status meanings (all fail closed; no state ever falls back to plaintext or to a generated key):
 *  READY          the encrypted registry loaded cleanly.
 *  PARTIAL        it loaded, but some records were damaged. save() is refused until quarantine().
 *  EMPTY          nothing is stored yet.
 *  MISSING_KEY    no valid 256-bit key. Files are not touched; registry() is null.
 *  CORRUPT        the encrypted file failed integrity checks. It is kept and saves are refused until quarantine().
 *  MIGRATION_FAILED  the legacy plain file could not be migrated. It is kept untouched.
 */
public final class KingSecureRegistryStore {

    /** Ceiling for the sealed registry text. Hex encoding roughly doubles the raw size, so this is the real limit. */
    public static final long MAX_STORE_BYTES = 64L * 1024L * 1024L;
    static final String LABEL = "resources";

    public enum Status { READY, PARTIAL, EMPTY, MISSING_KEY, CORRUPT, MIGRATION_FAILED }

    private final File encFile;
    private final File stateFile;
    private final File legacyFile;
    private final SecureRandom random;
    private final long maxBytes;
    private KingKeyProvider keys;
    private KingEncryptionProvider crypto;
    private KingResourceRegistry registry;
    private Status status;
    private String reason;
    private int skipped;
    private KingStorageMigration.Report migration;

    private KingSecureRegistryStore(File encFile, File stateFile, File legacyFile, KingKeyProvider keys,
                                    SecureRandom random, long maxBytes) {
        this.encFile = encFile;
        this.stateFile = stateFile;
        this.legacyFile = legacyFile;
        this.keys = keys;
        this.random = random;
        this.maxBytes = maxBytes;
    }

    /** Opens the store and runs startup migration. Never throws for expected failures; read status(). */
    public static KingSecureRegistryStore open(File encFile, File stateFile, File legacyFile,
                                               KingKeyProvider keys, SecureRandom random) {
        return open(encFile, stateFile, legacyFile, keys, random, MAX_STORE_BYTES);
    }

    static KingSecureRegistryStore open(File encFile, File stateFile, File legacyFile, KingKeyProvider keys,
                                        SecureRandom random, long maxBytes) {
        if (encFile == null || stateFile == null || legacyFile == null || keys == null || random == null) {
            throw new IllegalArgumentException("all paths, key provider and random are required");
        }
        KingSecureRegistryStore s = new KingSecureRegistryStore(encFile, stateFile, legacyFile, keys, random,
                maxBytes);
        s.start();
        return s;
    }

    private void start() {
        try {
            SecretKey k = keys.key();
            // Extractable keys must be exactly 256-bit AES. Keystore keys report no encoding and are checked by the platform.
            if (k == null || !"AES".equals(k.getAlgorithm())) throw new KingStorageException("no key");
            byte[] enc = k.getEncoded();
            if (enc != null && enc.length != 32) throw new KingStorageException("key is not 256-bit");
            crypto = new KingEncryptionProvider(keys, random);
        } catch (KingStorageException | RuntimeException e) {
            crypto = null;
        }
        if (crypto == null) {
            lock(Status.MISSING_KEY, "no valid key: storage is locked and nothing was changed");
            return;
        }
        // Complete an interrupted atomic replacement before deciding that the store is empty.
        // This must happen only after a usable key is available: locked storage is never mutated.
        try {
            KingAtomicFile.recoverBackup(encFile);
        } catch (IOException recoveryFailure) {
            lock(Status.CORRUPT, "encrypted registry replacement recovery failed; recovery files were preserved");
            return;
        }
        if (legacyFile.exists()) {
            migration = KingStorageMigration.migrate(legacyFile, encStore(), stateFile);
            if (migration.status == KingStorageMigration.Status.FAILED) {
                lock(Status.MIGRATION_FAILED, "migration failed: " + migration.reason);
                return;
            }
        }
        if (!encFile.exists()) {
            registry = new KingResourceRegistry();
            status = Status.EMPTY;
            return;
        }
        try {
            int[] sk = new int[1];
            KingResourceRegistry loaded = KingResourceRegistry.parse(encStore().load(), sk);
            skipped = sk[0];
            registry = loaded;
            status = skipped == 0 ? Status.READY : Status.PARTIAL;
            reason = skipped == 0 ? null : "some records are damaged; quarantine before saving";
        } catch (KingStorageException | IOException | IllegalArgumentException e) {
            lock(Status.CORRUPT, "stored registry failed integrity checks; the file was kept");
        }
    }

    private void lock(Status s, String why) {
        status = s;
        reason = why;
        registry = null;
    }

    private KingEncryptedConfigStore encStore() {
        return new KingEncryptedConfigStore(encFile, crypto, LABEL);
    }

    public synchronized Status status() {
        return status;
    }

    public synchronized String reason() {
        return reason;
    }

    /** Records skipped while loading. Zero unless the status is PARTIAL. */
    public synchronized int skipped() {
        return skipped;
    }

    public synchronized KingStorageMigration.Report migration() {
        return migration;
    }

    /** The live registry, or null when the status does not allow use (MISSING_KEY, MIGRATION_FAILED, CORRUPT). */
    public synchronized KingResourceRegistry registry() {
        return registry;
    }

    /** Writes the registry, verified before it replaces the stored copy. Allowed only in READY or EMPTY. */
    public synchronized void save() throws IOException, KingStorageException {
        if (status != Status.READY && status != Status.EMPTY) {
            throw new KingStorageException("save refused in state " + status);
        }
        writeNow();
    }

    private void writeNow() throws IOException, KingStorageException {
        if (crypto == null) throw new KingStorageException("no valid key");
        String text = registry.serialize();
        if (text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > maxBytes) {
            throw new KingStorageException("registry exceeds the storage ceiling");
        }
        encStore().save(text);
        status = Status.READY;
        reason = null;
        skipped = 0;
    }

    /**
     * Re-encrypts the registry under a new key. The new copy is written and verified beside the old one, and
     * only then replaces it. If anything fails, the old copy and the old key are left in place.
     */
    public synchronized void rotate(KingKeyProvider newKeys) throws IOException, KingStorageException {
        if (status != Status.READY && status != Status.EMPTY) {
            throw new KingStorageException("rotation refused in state " + status);
        }
        if (newKeys == null) throw new KingStorageException("no new key");
        SecretKey k = newKeys.key();
        if (k == null || !"AES".equals(k.getAlgorithm())) {
            throw new KingStorageException("new key must be AES-256");
        }
        // Android Keystore keys are deliberately non-exportable (getEncoded() == null).
        // For software/test providers, reject every extractable key except exactly 256-bit AES
        // before creating a staged file or touching the current encrypted registry.
        byte[] encoded = k.getEncoded();
        if (encoded != null && encoded.length != 32) {
            throw new KingStorageException("new key must be AES-256");
        }
        KingEncryptionProvider newCrypto = new KingEncryptionProvider(newKeys, random);
        String text = registry.serialize();
        File staged = new File(encFile.getPath() + ".rotate");
        new KingEncryptedConfigStore(staged, newCrypto, LABEL).save(text);
        try {
            String back = new KingEncryptedConfigStore(staged, newCrypto, LABEL).load();
            if (!back.equals(text)) throw new KingStorageException("rotation verification failed");
        } catch (IOException | KingStorageException e) {
            staged.delete();
            throw new KingStorageException("rotation verification failed");
        }
        KingAtomicFile.replace(staged, encFile);
        crypto = newCrypto;
        keys = newKeys;
    }

    /**
     * Moves a damaged encrypted file aside as "<name>.quarantine-<time>" and never deletes it. A CORRUPT store
     * starts empty. A PARTIAL store keeps its good records and writes them back.
     */
    public synchronized void quarantine() throws IOException, KingStorageException {
        if (status != Status.CORRUPT && status != Status.PARTIAL) {
            throw new KingStorageException("nothing to quarantine in state " + status);
        }
        if (crypto == null) throw new KingStorageException("no valid key");
        File aside = new File(encFile.getPath() + ".quarantine-" + System.currentTimeMillis());
        if (!encFile.renameTo(aside)) throw new IOException("cannot move damaged file aside");
        if (status == Status.CORRUPT) {
            registry = new KingResourceRegistry();
            status = Status.EMPTY;
            reason = null;
            skipped = 0;
            return;
        }
        writeNow();
    }
}
