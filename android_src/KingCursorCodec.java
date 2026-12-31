package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Signed pagination cursors. A cursor is hex(payload) + "." + hex(HMAC-SHA256(payload)), where the
 * payload is "v1|keyId|registryInstance|core|revision|issuedAtMs|anchor".
 *
 * The key is random per codec and stays in memory, so a cursor cannot be forged and a cursor from another
 * process or codec is UNKNOWN. Each failure has its own status: nothing is reported as a generic "invalid".
 * Anchors and cursors never carry configs, addresses or credentials.
 */
public final class KingCursorCodec {

    public static final long TTL_MS = 10L * 60L * 1000L;
    static final int MAX_TOKEN_CHARS = 1024;
    private static final String VERSION = "v1";
    private static final int FIELDS = 7;
    private static final String MAC_ALGORITHM = "HmacSHA256";

    public enum Status { OK, UNKNOWN, CORRUPTED, TAMPERED, EXPIRED, REGISTRY_MISMATCH }

    /** Result of verify(). Only OK carries an anchor and a revision. */
    public static final class Decoded {
        public final Status status;
        public final String anchor;
        public final long revision;
        public final String reason;

        Decoded(Status status, String anchor, long revision, String reason) {
            this.status = status;
            this.anchor = anchor;
            this.revision = revision;
            this.reason = reason;
        }
    }

    private final byte[] key = new byte[32];
    private final String keyId;

    public KingCursorCodec(SecureRandom random) {
        if (random == null) throw new IllegalArgumentException("random is required");
        random.nextBytes(key);
        byte[] id = new byte[4];
        random.nextBytes(id);
        this.keyId = hex(id);
    }

    /** Issues a cursor that resumes after {@code anchor} in the listing of {@code core} at {@code revision}. */
    public String issue(String registryInstance, String core, long revision, String anchor, long nowMs) {
        if (revision < 0L || nowMs < 0L) throw new IllegalArgumentException("negative cursor time or revision");
        requireSafe(registryInstance);
        requireSafe(core);
        requireSafe(anchor);
        String payload = String.join("|", VERSION, keyId, registryInstance, core,
                Long.toString(revision), Long.toString(nowMs), anchor);
        byte[] p = payload.getBytes(StandardCharsets.UTF_8);
        return hex(p) + "." + hex(mac(p));
    }

    /** Checks a cursor against this codec and the registry instance, core and clock it is being used with. */
    public Decoded verify(String token, String registryInstance, String core, long nowMs) {
        if (nowMs < 0L || registryInstance == null || core == null) {
            return new Decoded(Status.CORRUPTED, null, 0L, "invalid cursor verification context");
        }
        if (token == null || token.isEmpty() || token.length() > MAX_TOKEN_CHARS) {
            return new Decoded(Status.CORRUPTED, null, 0L, "malformed cursor");
        }
        int dot = token.indexOf('.');
        if (dot <= 0 || dot != token.lastIndexOf('.') || dot == token.length() - 1) {
            return new Decoded(Status.CORRUPTED, null, 0L, "malformed cursor");
        }
        byte[] p;
        byte[] tag;
        try {
            p = unhex(token.substring(0, dot));
            tag = unhex(token.substring(dot + 1));
        } catch (IllegalArgumentException e) {
            return new Decoded(Status.CORRUPTED, null, 0L, "malformed cursor");
        }
        String[] f = new String(p, StandardCharsets.UTF_8).split("\\|", -1);
        if (f.length != FIELDS || !VERSION.equals(f[0]) || f[6].isEmpty()) {
            return new Decoded(Status.CORRUPTED, null, 0L, "malformed cursor");
        }
        if (!keyId.equals(f[1])) {
            return new Decoded(Status.UNKNOWN, null, 0L, "cursor was not issued by this registry");
        }
        if (!MessageDigest.isEqual(mac(p), tag)) {
            return new Decoded(Status.TAMPERED, null, 0L, "cursor signature does not match");
        }
        long revision;
        long issuedAt;
        try {
            revision = Long.parseLong(f[4]);
            issuedAt = Long.parseLong(f[5]);
        } catch (NumberFormatException e) {
            return new Decoded(Status.CORRUPTED, null, 0L, "malformed cursor");
        }
        if (revision < 0L || issuedAt < 0L || issuedAt > nowMs) {
            return new Decoded(Status.CORRUPTED, null, 0L, "cursor contains an invalid time or revision");
        }
        if (!registryInstance.equals(f[2]) || !core.equals(f[3])) {
            return new Decoded(Status.REGISTRY_MISMATCH, null, 0L, "cursor belongs to another listing");
        }
        // issuedAt is known to be non-negative and not in the future, so subtraction cannot overflow.
        if (nowMs - issuedAt > TTL_MS) {
            return new Decoded(Status.EXPIRED, null, 0L, "cursor expired");
        }
        return new Decoded(Status.OK, f[6], revision, null);
    }

    private byte[] mac(byte[] data) {
        try {
            Mac m = Mac.getInstance(MAC_ALGORITHM);
            m.init(new SecretKeySpec(key, MAC_ALGORITHM));
            return m.doFinal(data);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("mac unavailable");
        }
    }

    private static void requireSafe(String s) {
        if (s == null || s.isEmpty() || s.indexOf('|') >= 0 || s.indexOf('.') >= 0) {
            throw new IllegalArgumentException("unsafe cursor field");
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString();
    }

    static byte[] unhex(String s) {
        if (s.length() % 2 != 0) throw new IllegalArgumentException("odd hex");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            int hi = Character.digit(s.charAt(2 * i), 16);
            int lo = Character.digit(s.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("bad hex");
            b[i] = (byte) ((hi << 4) | lo);
        }
        return b;
    }
}
