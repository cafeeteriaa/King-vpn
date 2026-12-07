package com.kingvpn.king_vpn;

/**
 * Authenticates recovery checkpoint bodies. A tag is produced for the exact UTF-8 bytes of the body. Implementations
 * must never expose key material: not through tag(), label(), exceptions or logs. Any failure to obtain the key is
 * reported as KingStorageException so the queue can fail closed.
 */
public interface KingCheckpointMac {

    /** Lowercase hex tag over the text. Throws when the key is unavailable, revoked or unusable. */
    String tag(String text) throws KingStorageException;

    /** A stable, non-secret label for the key source. */
    default String label() {
        return "checkpoint-mac";
    }
}
