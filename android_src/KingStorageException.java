package com.kingvpn.king_vpn;

/** Storage failure. The message is always generic: it never contains key, plaintext or ciphertext material. */
public final class KingStorageException extends Exception {

    private static final long serialVersionUID = 1L;

    public KingStorageException(String message) {
        super(message);
    }
}
