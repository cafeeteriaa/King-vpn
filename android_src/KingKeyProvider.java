package com.kingvpn.king_vpn;

import javax.crypto.SecretKey;

/**
 * Supplies the AES-256 key for config storage. Implementations live outside this file: the Android
 * Keystore adapter lives in android_src_unverified and the JVM test key lives in the test. Nothing in
 * the production path provides a default key, so a missing provider always fails closed.
 */
public interface KingKeyProvider {

    /** A non-null AES key of exactly 256 bits. Implementations must not return a key stored in source or on disk. */
    SecretKey key() throws KingStorageException;

    /** A stable label for the key source, written into the storage header. Contains no key material. */
    String keyLabel();
}
