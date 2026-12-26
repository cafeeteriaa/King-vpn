package com.kingvpn.king_vpn;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Run identity for one connection attempt. Every attempt gets a fresh runId, so evidence from an earlier
 * attempt can never be taken for the current one. The runId always starts with the resource id and "/",
 * which is the contract KingLiveMeasurement.run checks.
 *
 * Uniqueness comes from three parts: a process-wide sequence number, the clock, and random bytes that
 * survive a process restart. Pure Java: no Android types.
 */
public final class KingRunIds {

    private static final AtomicLong SEQUENCE = new AtomicLong();
    private static final SecureRandom RANDOM = new SecureRandom();

    private KingRunIds() {
        throw new AssertionError("no instances");
    }

    /** A new runId for {@code resourceId} at {@code nowMs}. Never null, never reused within this process. */
    public static String next(String resourceId, long nowMs) {
        if (resourceId == null || resourceId.isEmpty() || resourceId.contains("/")) {
            throw new IllegalArgumentException("resourceId must be non-empty and must not contain '/'");
        }
        if (nowMs < 0L) throw new IllegalArgumentException("nowMs must be monotonic and non-negative");
        byte[] random = new byte[8];
        RANDOM.nextBytes(random);
        return resourceId + "/" + Long.toString(nowMs, 36) + "-" + Long.toString(nextSequence(), 36)
                + "-" + hex(random);
    }

    /**
     * Monotonic process-wide sequence. Saturates by refusing new identities instead of wrapping
     * and eventually reusing a sequence component from an older run.
     */
    private static long nextSequence() {
        while (true) {
            long current = SEQUENCE.get();
            if (current == Long.MAX_VALUE) {
                throw new IllegalStateException("run identity sequence exhausted");
            }
            long next = current + 1L;
            if (SEQUENCE.compareAndSet(current, next)) return next;
        }
    }

    /**
     * Stable, non-reversible resource id for a configuration. The raw config (which holds credentials) never
     * appears in a runId or a log line; only this digest does.
     */
    public static String resourceIdFor(String configKey) {
        if (configKey == null || configKey.isEmpty()) {
            throw new IllegalArgumentException("configKey is required");
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(configKey.getBytes(StandardCharsets.UTF_8));
            return "res-" + hex(java.util.Arrays.copyOf(digest, 16));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every JVM", e);
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
