package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HMAC-SHA256 checkpoint authenticator over a raw key held in memory. Used by the pure-Java path and by JVM checks.
 * On device the Keystore-backed implementation (android_src_unverified) is used instead, so the key never leaves
 * AndroidKeyStore. The key is copied on construction and is never returned or logged.
 */
public final class KingHmacCheckpointMac implements KingCheckpointMac {

    static final int MIN_KEY_BYTES = 32;

    private final byte[] key;

    public KingHmacCheckpointMac(byte[] key) {
        if (key == null || key.length < MIN_KEY_BYTES) {
            throw new IllegalArgumentException("checkpoint key must be at least " + MIN_KEY_BYTES + " bytes");
        }
        this.key = key.clone();
    }

    @Override
    public String tag(String text) throws KingStorageException {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return KingCursorCodec.hex(m.doFinal(text.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException ex) {
            throw new KingStorageException("checkpoint authentication unavailable");
        }
    }

    @Override
    public String label() {
        return "hmac-sha256:in-memory";
    }
}
