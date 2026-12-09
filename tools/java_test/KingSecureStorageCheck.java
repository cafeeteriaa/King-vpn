package com.kingvpn.king_vpn;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** Uses a JVM-only key provider defined here. It is never part of the production sources. */
public final class KingSecureStorageCheck {
    private static int checks = 0;
    private static final String SECRET_UUID = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    private static final String SECRET_PASS = "very-secret-password-42";

    /** TEST ONLY. Generates a fresh AES-256 key per instance. Not a Keystore and not for release. */
    static final class TestOnlyKeyProvider implements KingKeyProvider {
        private final SecretKey key;
        private final String label;

        TestOnlyKeyProvider(SecretKey key, String label) {
            this.key = key;
            this.label = label;
        }

        @Override
        public SecretKey key() {
            return key;
        }

        @Override
        public String keyLabel() {
            return label;
        }
    }

    /** Returns the same nonce every time, to exercise duplicate-nonce refusal. */
    static final class FixedNonceRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;

        @Override
        public void nextBytes(byte[] bytes) {
            Arrays.fill(bytes, (byte) 7);
        }
    }

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static void expectStorage(Runnable r, String name) {
        checks++;
        try {
            r.run();
        } catch (RuntimeException e) {
            if (e.getCause() instanceof KingStorageException) return;
            System.out.println("check failed (wrong exception): " + name);
            System.exit(1);
        }
        System.out.println("check failed (no failure): " + name);
        System.exit(1);
    }

    private static void expectFail(StorageOp op, String name) {
        checks++;
        try {
            op.run();
        } catch (KingStorageException | IOException e) {
            if (e.getMessage() != null && (e.getMessage().contains(SECRET_UUID) || e.getMessage().contains(SECRET_PASS))) {
                System.out.println("check failed (secret in message): " + name);
                System.exit(1);
            }
            return;
        } catch (RuntimeException e) {
            System.out.println("check failed (unexpected runtime): " + name);
            System.exit(1);
        }
        System.out.println("check failed (accepted): " + name);
        System.exit(1);
    }

    interface StorageOp {
        void run() throws IOException, KingStorageException;
    }

    private static SecretKey newKey() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    private static byte[] nonceOf(byte[] sealed) {
        return Arrays.copyOfRange(sealed, 1, 13);
    }

    public static void main(String[] args) throws Exception {
        SecureRandom rnd = new SecureRandom();
        SecretKey key = newKey();
        KingEncryptionProvider enc = new KingEncryptionProvider(new TestOnlyKeyProvider(key, "TEST-ONLY"), rnd);
        byte[] aad = "label-a".getBytes(StandardCharsets.UTF_8);
        byte[] plain = ("config " + SECRET_UUID + " " + SECRET_PASS).getBytes(StandardCharsets.UTF_8);

        // Round trips.
        byte[] s1 = enc.seal(plain, aad);
        check(Arrays.equals(enc.open(s1, aad), plain), "seal then open returns the plaintext");
        check(Arrays.equals(enc.open(enc.seal(new byte[0], aad), aad), new byte[0]), "empty plaintext round trips");
        String uni = "\u0646\u0627\u0645 \ud83d\ude00 \u00fc";
        check(new String(enc.open(enc.seal(uni.getBytes(StandardCharsets.UTF_8), aad), aad), StandardCharsets.UTF_8).equals(uni),
                "unicode round trips");
        byte[] large = new byte[512 * 1024];
        rnd.nextBytes(large);
        check(Arrays.equals(enc.open(enc.seal(large, aad), aad), large), "512 KB payload round trips");

        // Randomness and nonce uniqueness.
        Set<String> nonces = new HashSet<>();
        byte[] first = null;
        for (int i = 0; i < 2000; i++) {
            byte[] s = enc.seal(plain, aad);
            if (first == null) first = s;
            nonces.add(KingEncryptionProvider.hex(nonceOf(s)));
        }
        check(nonces.size() == 2000, "2000 seals use 2000 distinct nonces");
        check(!Arrays.equals(first, enc.seal(plain, aad)), "same plaintext never gives the same ciphertext");

        // Duplicate nonce is refused, never reused.
        KingEncryptionProvider fixed = new KingEncryptionProvider(new TestOnlyKeyProvider(key, "TEST-ONLY"), new FixedNonceRandom());
        fixed.seal(plain, aad);
        expectStorage(() -> {
            try {
                fixed.seal(plain, aad);
            } catch (KingStorageException e) {
                throw new RuntimeException(e);
            }
        }, "repeated nonce refused");

        // Tampering: every altered part fails the same way.
        byte[] flipCt = s1.clone();
        flipCt[20] ^= 0x01;
        expectFail(() -> enc.open(flipCt, aad), "corrupted ciphertext");
        byte[] flipTag = s1.clone();
        flipTag[flipTag.length - 1] ^= (byte) 0x80;
        expectFail(() -> enc.open(flipTag, aad), "modified authentication tag");
        expectFail(() -> enc.open(Arrays.copyOf(s1, 10), aad), "truncated block");
        byte[] badVersion = s1.clone();
        badVersion[0] = 9;
        expectFail(() -> enc.open(badVersion, aad), "unknown version");
        expectFail(() -> enc.open(s1, "label-b".getBytes(StandardCharsets.UTF_8)), "wrong associated data");
        expectFail(() -> enc.open(null, aad), "null block");

        // Wrong key.
        KingEncryptionProvider wrong = new KingEncryptionProvider(new TestOnlyKeyProvider(newKey(), "OTHER"), rnd);
        expectFail(() -> wrong.open(s1, aad), "wrong key");

        // Missing, wrong-length and wrong-algorithm keys fail closed.
        KingEncryptionProvider none = new KingEncryptionProvider(new KingKeyProvider() {
            @Override
            public SecretKey key() {
                return null;
            }

            @Override
            public String keyLabel() {
                return "none";
            }
        }, rnd);
        expectFail(() -> none.seal(plain, aad), "missing key on seal");
        expectFail(() -> none.open(s1, aad), "missing key on open");
        KingEncryptionProvider shortKey = new KingEncryptionProvider(new TestOnlyKeyProvider(
                new SecretKeySpec(new byte[16], "AES"), "short"), rnd);
        expectFail(() -> shortKey.seal(plain, aad), "128-bit key refused");
        KingEncryptionProvider hmac = new KingEncryptionProvider(new TestOnlyKeyProvider(
                new SecretKeySpec(new byte[32], "HmacSHA256"), "hmac"), rnd);
        expectFail(() -> hmac.seal(plain, aad), "non-AES key refused");

        // Store: round trip, no plaintext on disk, tampered file fails and is kept.
        File dir = Files.createTempDirectory("king-store").toFile();
        File f = new File(dir, "configs.enc");
        KingEncryptedConfigStore store = new KingEncryptedConfigStore(f, enc, "configs");
        store.save("secret " + SECRET_UUID + " " + SECRET_PASS);
        byte[] onDisk = Files.readAllBytes(f.toPath());
        check(!new String(onDisk, StandardCharsets.ISO_8859_1).contains(SECRET_UUID)
                && !new String(onDisk, StandardCharsets.ISO_8859_1).contains(SECRET_PASS), "no plaintext on disk");
        check(store.load().equals("secret " + SECRET_UUID + " " + SECRET_PASS), "store round trip");
        store.save("second version");
        check(store.load().equals("second version") && !new File(f.getPath() + ".tmp").exists(), "save replaces atomically");
        byte[] good = Files.readAllBytes(f.toPath());
        good[good.length - 3] ^= 0x10;
        Files.write(f.toPath(), good);
        expectFail(store::load, "tampered store file");
        check(f.exists(), "failed open does not delete the file");
        Files.write(f.toPath(), new byte[] { 1, 2, 3 });
        expectFail(store::load, "garbage store file");
        check(f.exists(), "garbage file kept for recovery");
        check(new KingEncryptedConfigStore(new File(dir, "missing.enc"), enc, "x").exists() == false, "missing store reports absent");

        // Label binding: a block copied to another store fails.
        File copied = new File(dir, "copied.enc");
        store.save("bound");
        Files.copy(f.toPath(), copied.toPath());
        expectFail(new KingEncryptedConfigStore(copied, enc, "other-label")::load, "block bound to its label");

        // Interrupted write leaves the previous file intact.
        store.save("stable");
        Files.write(new File(f.getPath() + ".tmp").toPath(), new byte[] { 9, 9, 9 });
        check(store.load().equals("stable"), "leftover temp file never affects the real file");

        // Redaction.
        String raw = "vless://" + SECRET_UUID + "@host.example:443 {\"password\":\"" + SECRET_PASS + "\"} PrivateKey = "
                + SECRET_PASS + " token=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
        String red = KingSecretRedactor.redact(raw);
        check(!red.contains(SECRET_UUID) && !red.contains(SECRET_PASS)
                && !red.contains("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"), "redactor removes all credential forms");
        check(red.contains("vless://***@") && red.contains("\"password\":\"***\"") && red.contains("PrivateKey = ***"),
                "redactor leaves visible markers where secrets were");

        // Migration. Build a plain registry with records that carry secrets.
        File plain1 = new File(dir, "resources.txt");
        File enc1 = new File(dir, "resources.enc");
        File state1 = new File(dir, "migration.state");
        KingResourceRegistry legacy = new KingResourceRegistry();
        legacy.add("vless://" + SECRET_UUID.replace("aaaaaaaa", "11111111") + "@a.example:443?security=tls#Main",
                "xray", KingResourceRegistry.Kind.PERSONAL, "me", 1000L);
        legacy.add("vless://11111111-2222-3333-4444-555555555555@b.example:443?security=tls#Two", null,
                KingResourceRegistry.Kind.ONLINE, "feed", 1000L);
        legacy.save(plain1);
        int legacyRecords = legacy.stats().total;
        KingEncryptedConfigStore encStore = new KingEncryptedConfigStore(enc1, enc, "resources");
        KingStorageMigration.Report r1 = KingStorageMigration.migrate(plain1, encStore, state1);
        check(r1.status == KingStorageMigration.Status.MIGRATED && r1.records == legacyRecords, "migration succeeds with counts");
        check(!plain1.exists() && enc1.exists() && state1.exists(), "plain removed only after verified copy");
        check(!r1.toString().contains(SECRET_UUID) && !r1.toString().contains("a.example"), "migration report has no secrets");
        check(KingResourceRegistry.parse(encStore.load(), new int[1]).stats().total == legacyRecords, "encrypted copy holds all records");
        KingStorageMigration.Report again = KingStorageMigration.migrate(plain1, encStore, state1);
        check(again.status == KingStorageMigration.Status.ALREADY_DONE && !plain1.exists(), "second run is safe and does not recreate plain data");

        // Missing key: nothing is deleted.
        File plain2 = new File(dir, "resources2.txt");
        legacy.save(plain2);
        byte[] before2 = Files.readAllBytes(plain2.toPath());
        KingEncryptedConfigStore noKeyStore = new KingEncryptedConfigStore(new File(dir, "r2.enc"), none, "r2");
        KingStorageMigration.Report nk = KingStorageMigration.migrate(plain2, noKeyStore, new File(dir, "s2.state"));
        check(nk.status == KingStorageMigration.Status.FAILED && plain2.exists()
                && Arrays.equals(before2, Files.readAllBytes(plain2.toPath())), "missing key leaves plain data untouched");

        // Interrupted migration: leftover temp file, then a clean run finishes.
        File plain3 = new File(dir, "resources3.txt");
        legacy.save(plain3);
        Files.write(new File(dir, "r3.enc.tmp").toPath(), new byte[] { 1, 2 });
        KingStorageMigration.Report ir = KingStorageMigration.migrate(plain3, new KingEncryptedConfigStore(new File(dir, "r3.enc"), enc, "r3"),
                new File(dir, "s3.state"));
        check(ir.status == KingStorageMigration.Status.MIGRATED && !plain3.exists(), "interrupted run completes on retry");

        // Restart after encryption but before the state marker: the next run finishes cleanly.
        File plain4 = new File(dir, "resources4.txt");
        legacy.save(plain4);
        KingEncryptedConfigStore s4 = new KingEncryptedConfigStore(new File(dir, "r4.enc"), enc, "r4");
        s4.save(legacy.serialize());
        KingStorageMigration.Report rr = KingStorageMigration.migrate(plain4, s4, new File(dir, "s4.state"));
        check(rr.status == KingStorageMigration.Status.MIGRATED && rr.records == legacyRecords && !plain4.exists(),
                "restart mid-migration recovers");

        // A broken encrypted copy after a finished migration must not delete anything.
        File plain5 = new File(dir, "resources5.txt");
        legacy.save(plain5);
        KingEncryptedConfigStore s5 = new KingEncryptedConfigStore(new File(dir, "r5.enc"), enc, "r5");
        File st5 = new File(dir, "s5.state");
        KingStorageMigration.migrate(new File(dir, "none.txt"), s5, st5);
        s5.save(legacy.serialize());
        st5.createNewFile();
        Files.write(st5.toPath(), "KING-MIGRATION v1 DONE records=2\n".getBytes(StandardCharsets.US_ASCII));
        byte[] bad5 = Files.readAllBytes(new File(dir, "r5.enc").toPath());
        bad5[bad5.length - 2] ^= 0x04;
        Files.write(new File(dir, "r5.enc").toPath(), bad5);
        KingStorageMigration.Report br = KingStorageMigration.migrate(plain5, s5, st5);
        check(br.status == KingStorageMigration.Status.FAILED && plain5.exists(), "broken copy never deletes plain data");

        // Concurrency on the provider.
        final KingEncryptionProvider shared = enc;
        final List<String> errors = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (int t = 0; t < 4; t++) {
            Thread th = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        for (int i = 0; i < 200; i++) {
                            byte[] s = shared.seal(plain, aad);
                            if (!Arrays.equals(shared.open(s, aad), plain)) errors.add("mismatch");
                        }
                    } catch (KingStorageException e) {
                        errors.add("storage");
                    }
                }
            });
            threads.add(th);
            th.start();
        }
        for (Thread th : threads) th.join();
        check(errors.isEmpty(), "concurrent seal and open stay correct");

        // Registry totals stay exact through parse.
        KingResourceRegistry tot = new KingResourceRegistry();
        tot.add("vless://11111111-2222-3333-4444-555555555555@t.example:443#t", "xray", KingResourceRegistry.Kind.ONLINE, "s", 1L);
        long expected = "vless://11111111-2222-3333-4444-555555555555@t.example:443#t".getBytes(StandardCharsets.UTF_8).length;
        // The add above names the xray core, so exactly one record holds the raw text.
        check(tot.totalRawBytes() == expected, "raw byte budget tracked on add");
        check(KingResourceRegistry.parse(tot.serialize(), new int[1]).totalRawBytes() == tot.totalRawBytes(),
                "raw byte budget tracked through parse");

        System.out.println("KingSecureStorageCheck OK: " + checks + " checks");
    }
}
