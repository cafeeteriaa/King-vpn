package com.kingvpn.king_vpn;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AES-256-GCM with a fresh random 96-bit nonce for every seal. Wire format: one version byte, the
 * nonce, then ciphertext with its 128-bit tag. open() checks the version, the length and the tag, and
 * never reveals which check failed. Nonces seen by this instance are remembered, so a repeat is refused.
 */
public final class KingEncryptionProvider {

    public static final byte VERSION = 1;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int KEY_BYTES = 32;
    private static final int MAX_REMEMBERED_NONCES = 100_000;

    private final KingKeyProvider keys;
    private final SecureRandom random;
    private final Set<String> seenNonces = new LinkedHashSet<>();

    public KingEncryptionProvider(KingKeyProvider keys, SecureRandom random) {
        if (keys == null || random == null) throw new IllegalArgumentException("key provider and random are required");
        this.keys = keys;
        this.random = random;
    }

    public synchronized byte[] seal(byte[] plain, byte[] aad) throws KingStorageException {
        if (plain == null || aad == null) throw new KingStorageException("invalid input");
        SecretKey key = checkedKey();
        byte[] nonce = new byte[NONCE_BYTES];
        String nonceHex = null;
        for (int attempt = 0; attempt < 8; attempt++) {
            random.nextBytes(nonce);
            nonceHex = hex(nonce);
            if (!seenNonces.contains(nonceHex)) break;
            nonceHex = null;
        }
        if (nonceHex == null) throw new KingStorageException("nonce generation failed");
        remember(nonceHex);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad);
            byte[] ct = c.doFinal(plain);
            byte[] out = new byte[1 + NONCE_BYTES + ct.length];
            out[0] = VERSION;
            System.arraycopy(nonce, 0, out, 1, NONCE_BYTES);
            System.arraycopy(ct, 0, out, 1 + NONCE_BYTES, ct.length);
            return out;
        } catch (java.security.GeneralSecurityException e) {
            throw new KingStorageException("encryption failed");
        }
    }

    public synchronized byte[] open(byte[] sealed, byte[] aad) throws KingStorageException {
        if (sealed == null || aad == null || sealed.length < 1 + NONCE_BYTES + TAG_BITS / 8) {
            throw new KingStorageException("integrity check failed");
        }
        if (sealed[0] != VERSION) throw new KingStorageException("integrity check failed");
        SecretKey key = checkedKey();
        byte[] nonce = Arrays.copyOfRange(sealed, 1, 1 + NONCE_BYTES);
        byte[] ct = Arrays.copyOfRange(sealed, 1 + NONCE_BYTES, sealed.length);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(aad);
            return c.doFinal(ct);
        } catch (java.security.GeneralSecurityException e) {
            throw new KingStorageException("integrity check failed");
        }
    }

    private SecretKey checkedKey() throws KingStorageException {
        SecretKey k = keys.key();
        if (k == null || !"AES".equals(k.getAlgorithm())) {
            throw new KingStorageException("no valid 256-bit key available");
        }
        // Hardware-backed keys (Android Keystore) are non-extractable: getEncoded() is null and the size
        // cannot be checked here, so the platform enforces it. Any extractable key must be exactly 256 bits.
        byte[] encoded = k.getEncoded();
        if (encoded != null && encoded.length != KEY_BYTES) {
            throw new KingStorageException("no valid 256-bit key available");
        }
        return k;
    }

    private void remember(String nonceHex) {
        seenNonces.add(nonceHex);
        while (seenNonces.size() > MAX_REMEMBERED_NONCES) {
            java.util.Iterator<String> it = seenNonces.iterator();
            it.next();
            it.remove();
        }
    }

    /** True when this instance has already used the nonce. Exposed for the duplicate-nonce tests. */
    synchronized boolean nonceSeen(String nonceHex) {
        return seenNonces.contains(nonceHex);
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString();
    }
}
