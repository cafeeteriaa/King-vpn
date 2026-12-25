package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** End-to-end checks of the production registry store: startup migration, key states, corruption, rotation, no plaintext. */
public final class KingSecureRegistryCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";

    /** TEST ONLY key source. Not a Keystore and not part of production. */
    static final class TestKey implements KingKeyProvider {
        private final SecretKey key;

        TestKey(SecretKey key) {
            this.key = key;
        }

        @Override
        public SecretKey key() {
            return key;
        }

        @Override
        public String keyLabel() {
            return "test";
        }
    }

    /** Reports no key at all, as a device without a usable Keystore would. */
    static final class NoKey implements KingKeyProvider {
        @Override
        public SecretKey key() throws KingStorageException {
            throw new KingStorageException("no valid 256-bit key available");
        }

        @Override
        public String keyLabel() {
            return "none";
        }
    }

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static SecretKey aes(int bits) {
        try {
            KeyGenerator g = KeyGenerator.getInstance("AES");
            g.init(bits);
            return g.generateKey();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String vless(String host) {
        return "vless://" + UUID + "@" + host + ":443?security=tls#n";
    }

    private static void addAndSave(KingSecureRegistryStore s, String host) throws Exception {
        KingResourceRegistry.AddResult a = s.registry().add(vless(host), "xray", KingResourceRegistry.Kind.ONLINE,
                "src", NOW);
        check(a.status == KingResourceRegistry.AddStatus.ADDED, "add " + host);
        s.save();
    }

    private static KingSecureRegistryStore open(File dir, KingKeyProvider keys, File legacy) {
        return KingSecureRegistryStore.open(new File(dir, "registry.enc"), new File(dir, "registry.migrated"),
                legacy, keys, new SecureRandom());
    }

    private static byte[] bytes(File f) throws IOException {
        return Files.readAllBytes(f.toPath());
    }

    /** True when any file holds the text or its hex form. Registry fields are hex-encoded, so both forms matter. */
    private static boolean anyFileContains(File dir, String needle) throws IOException {
        String hex = hexOf(needle);
        File[] files = dir.listFiles();
        if (files == null) return false;
        for (File f : files) {
            if (!f.isFile()) continue;
            String text = new String(bytes(f), StandardCharsets.ISO_8859_1);
            if (text.contains(needle) || text.contains(hex)) return true;
        }
        return false;
    }

    private static String hexOf(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory("king-store-check").toFile();
        try {
            run(root);
        } finally {
            deleteTree(root);
        }
        System.out.println("KingSecureRegistryCheck OK: " + checks + " checks");
    }

    private static void run(File root) throws Exception {
        SecretKey keyA = aes(256);
        SecretKey keyB = aes(256);
        KingKeyProvider a = new TestKey(keyA);

        // Fresh start: empty, usable, saves encrypted, nothing readable on disk afterwards.
        File d1 = mk(root, "fresh");
        KingSecureRegistryStore s1 = open(d1, a, new File(d1, "legacy.txt"));
        check(s1.status() == KingSecureRegistryStore.Status.EMPTY && s1.registry() != null, "fresh store is EMPTY and usable");
        addAndSave(s1, "one.example");
        addAndSave(s1, "two.example");
        check(s1.status() == KingSecureRegistryStore.Status.READY, "saved store is READY");
        check(!anyFileContains(d1, "one.example") && !anyFileContains(d1, UUID), "no plaintext on disk after save");
        // Simulate process death after the previous target was moved to the atomic backup.
        File interruptedTarget = new File(d1, "registry.enc");
        File interruptedBackup = new File(d1, "registry.enc.bak");
        check(interruptedTarget.renameTo(interruptedBackup), "simulate interrupted atomic replacement");
        KingSecureRegistryStore recovered = open(d1, a, new File(d1, "legacy.txt"));
        check(recovered.status() == KingSecureRegistryStore.Status.READY
                        && recovered.registry().stats().total == 2,
                "startup restores an interrupted replacement before treating storage as empty");
        check(interruptedTarget.isFile() && !interruptedBackup.exists(),
                "startup recovery restores the encrypted target and retires the backup");

        KingSecureRegistryStore r1 = open(d1, a, new File(d1, "legacy.txt"));
        check(r1.status() == KingSecureRegistryStore.Status.READY && r1.registry().stats().total == 2,
                "reopen restores both records");
        check(new File(d1, "registry.enc.tmp").exists() == false && new File(d1, "registry.enc.rotate").exists() == false,
                "no temp files left behind");

        // Startup migration from a legacy plaintext file: migrated, plaintext removed, data intact.
        File d2 = mk(root, "legacy");
        File legacy = new File(d2, "registry.txt");
        KingResourceRegistry old = new KingResourceRegistry();
        old.add(vless("l1.example"), "xray", KingResourceRegistry.Kind.OFFLINE, "file", NOW);
        old.add(vless("l2.example"), "xray", KingResourceRegistry.Kind.OFFLINE, "file", NOW);
        writeLegacy(old, legacy);
        check(anyFileContains(d2, "l1.example") && anyFileContains(d2, UUID), "legacy file holds the records before migration");
        KingSecureRegistryStore m = open(d2, a, legacy);
        check(m.status() == KingSecureRegistryStore.Status.READY, "migration at startup leaves a READY store");
        check(m.migration() != null && m.migration().status == KingStorageMigration.Status.MIGRATED, "migration reported");
        check(!legacy.exists(), "legacy plaintext removed after verified migration");
        check(!anyFileContains(d2, "l1.example") && !anyFileContains(d2, UUID), "no plaintext after migration");
        check(m.registry().stats().total == 2, "migrated records all present");

        // Missing key with legacy data: nothing is touched, no fallback, no generated key.
        File d3 = mk(root, "nokey-legacy");
        File legacy3 = new File(d3, "registry.txt");
        writeLegacy(old, legacy3);
        byte[] legacyBefore = bytes(legacy3);
        KingSecureRegistryStore nk = open(d3, new NoKey(), legacy3);
        check(nk.status() == KingSecureRegistryStore.Status.MISSING_KEY, "missing key reports MISSING_KEY");
        check(nk.registry() == null, "no registry is handed out without a key");
        check(Arrays.equals(legacyBefore, bytes(legacy3)), "legacy file untouched without a key");
        check(!new File(d3, "registry.enc").exists(), "no encrypted file created without a key");
        check(refusesSave(nk), "save refused without a key");

        // Missing key with an existing encrypted copy: the copy is left byte for byte.
        File d4 = mk(root, "nokey-enc");
        KingSecureRegistryStore w4 = open(d4, a, new File(d4, "none.txt"));
        addAndSave(w4, "k.example");
        byte[] blob = bytes(new File(d4, "registry.enc"));
        KingSecureRegistryStore nk4 = open(d4, new NoKey(), new File(d4, "none.txt"));
        check(nk4.status() == KingSecureRegistryStore.Status.MISSING_KEY && nk4.registry() == null, "no-key open locks");
        check(Arrays.equals(blob, bytes(new File(d4, "registry.enc"))), "encrypted copy untouched without a key");

        // A key that is not 256-bit is treated as missing, not used.
        KingKeyProvider short16 = new TestKey(new SecretKeySpec(new byte[16], "AES"));
        KingSecureRegistryStore sh = open(d4, short16, new File(d4, "none.txt"));
        check(sh.status() == KingSecureRegistryStore.Status.MISSING_KEY, "short key is MISSING_KEY, never used");
        check(Arrays.equals(blob, bytes(new File(d4, "registry.enc"))), "copy untouched by short key");

        // Wrong key on an existing copy: CORRUPT, file kept, saves refused, quarantine keeps the bytes.
        KingSecureRegistryStore wrong = open(d4, new TestKey(keyB), new File(d4, "none.txt"));
        check(wrong.status() == KingSecureRegistryStore.Status.CORRUPT, "wrong key reports CORRUPT");
        check(Arrays.equals(blob, bytes(new File(d4, "registry.enc"))), "file kept when it cannot be opened");
        check(refusesSave(wrong), "save refused on a corrupt store");
        wrong.quarantine();
        check(wrong.status() == KingSecureRegistryStore.Status.EMPTY, "quarantine leaves an EMPTY store");
        File[] quarantined = d4.listFiles((dir, name) -> name.startsWith("registry.enc.quarantine-"));
        check(quarantined != null && quarantined.length == 1 && Arrays.equals(blob, bytes(quarantined[0])),
                "quarantined copy kept byte for byte");
        check(!new File(d4, "registry.enc").exists(), "damaged name is freed after quarantine");
        addAndSave(wrong, "after.example");
        check(open(d4, new TestKey(keyB), new File(d4, "none.txt")).registry().stats().total == 1,
                "store works again after quarantine");

        // Garbage bytes under the store name: CORRUPT.
        File d5 = mk(root, "garbage");
        Files.write(new File(d5, "registry.enc").toPath(), "not a store at all".getBytes(StandardCharsets.US_ASCII));
        KingSecureRegistryStore g = open(d5, a, new File(d5, "none.txt"));
        check(g.status() == KingSecureRegistryStore.Status.CORRUPT, "garbage is CORRUPT");
        check(new File(d5, "registry.enc").exists(), "garbage file kept");

        // Partially damaged registry: good records load, damaged lines are counted, saves wait for quarantine.
        File d6 = mk(root, "partial");
        KingResourceRegistry good = new KingResourceRegistry();
        good.add(vless("p1.example"), "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        String damaged = good.serialize() + "this line is damaged\n";
        new KingEncryptedConfigStore(new File(d6, "registry.enc"), new KingEncryptionProvider(a, new SecureRandom()),
                "resources").save(damaged);
        KingSecureRegistryStore pt = open(d6, a, new File(d6, "none.txt"));
        check(pt.status() == KingSecureRegistryStore.Status.PARTIAL && pt.skipped() == 1, "damaged line counted");
        check(pt.registry().stats().total == 1, "good records still load");
        check(refusesSave(pt), "save refused while partial");
        pt.quarantine();
        check(pt.status() == KingSecureRegistryStore.Status.READY && pt.registry().stats().total == 1,
                "quarantine keeps good records and rewrites a clean file");
        check(open(d6, a, new File(d6, "none.txt")).skipped() == 0, "rewritten file loads clean");

        // Rotation: new key works, old key no longer opens the file, old copy kept if rotation fails.
        File d7 = mk(root, "rotate");
        KingSecureRegistryStore rot = open(d7, a, new File(d7, "none.txt"));
        addAndSave(rot, "rot1.example");
        addAndSave(rot, "rot2.example");
        byte[] before = bytes(new File(d7, "registry.enc"));
        KingKeyProvider badNew = new TestKey(new SecretKeySpec(new byte[16], "AES"));
        boolean failed = false;
        try {
            rot.rotate(badNew);
        } catch (KingStorageException expected) {
            failed = true;
        }
        check(failed, "rotation to a bad key fails");
        check(Arrays.equals(before, bytes(new File(d7, "registry.enc"))), "failed rotation leaves the old copy untouched");
        KingKeyProvider nonAes = new TestKey(new SecretKeySpec(new byte[32], "HmacSHA256"));
        boolean nonAesFailed = false;
        try {
            rot.rotate(nonAes);
        } catch (KingStorageException expected) {
            nonAesFailed = true;
        }
        check(nonAesFailed, "rotation rejects non-AES key material");
        check(Arrays.equals(before, bytes(new File(d7, "registry.enc"))),
                "non-AES rotation leaves the previous encrypted copy untouched");
        check(!new File(d7, "registry.enc.rotate").exists(), "failed rotation leaves no staged copy");
        check(open(d7, a, new File(d7, "none.txt")).registry().stats().total == 2, "old key still works after failed rotation");

        KingKeyProvider b = new TestKey(keyB);
        rot.rotate(b);
        check(!Arrays.equals(before, bytes(new File(d7, "registry.enc"))), "rotation replaces the stored copy");
        check(open(d7, a, new File(d7, "none.txt")).status() == KingSecureRegistryStore.Status.CORRUPT,
                "old key no longer opens the rotated copy");
        KingSecureRegistryStore after = open(d7, b, new File(d7, "none.txt"));
        check(after.status() == KingSecureRegistryStore.Status.READY && after.registry().stats().total == 2,
                "new key opens the rotated copy with all records");

        // Size ceiling: a registry above the ceiling is refused and the stored copy is not replaced.
        File d8 = mk(root, "ceiling");
        KingSecureRegistryStore small = KingSecureRegistryStore.open(new File(d8, "registry.enc"),
                new File(d8, "registry.migrated"), new File(d8, "none.txt"), a, new SecureRandom(), 40L);
        small.registry().add(vless("big.example"), "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        check(refusesSave(small), "save above the size ceiling is refused");
        check(!new File(d8, "registry.enc").exists(), "nothing written when above the ceiling");

        // Concurrency: mutations from several threads and saves together leave a complete, readable copy.
        File d9 = mk(root, "concurrent");
        final KingSecureRegistryStore cs = open(d9, a, new File(d9, "none.txt"));
        Thread[] writers = new Thread[4];
        for (int t = 0; t < writers.length; t++) {
            final int id = t;
            writers[t] = new Thread(() -> {
                for (int i = 0; i < 25; i++) {
                    cs.registry().add(vless("w" + id + "-" + i + ".example"), "xray",
                            KingResourceRegistry.Kind.ONLINE, "s", NOW);
                }
            });
        }
        Thread saver = new Thread(() -> {
            for (int i = 0; i < 5; i++) {
                try {
                    cs.save();
                } catch (Exception e) {
                    // a save racing with adds is allowed to fail only with a defined storage error
                }
            }
        });
        for (Thread w : writers) w.start();
        saver.start();
        for (Thread w : writers) w.join();
        saver.join();
        cs.save();
        check(open(d9, a, new File(d9, "none.txt")).registry().stats().total == 100, "concurrent adds all persisted");
        check(new File(d9, "registry.enc.tmp").exists() == false, "no temp left after concurrent saves");

    }

    @SuppressWarnings("deprecation")
    private static void writeLegacy(KingResourceRegistry r, File f) throws IOException {
        r.save(f);
    }

    private static boolean refusesSave(KingSecureRegistryStore s) {
        try {
            s.save();
            return false;
        } catch (Exception expected) {
            return true;
        }
    }

    private static File mk(File root, String name) {
        File d = new File(root, name);
        check(d.mkdirs(), "mkdir " + name);
        return d;
    }

    private static void deleteTree(File f) {
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteTree(k);
        f.delete();
    }
}
