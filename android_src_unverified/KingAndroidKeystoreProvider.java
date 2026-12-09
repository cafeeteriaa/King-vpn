package com.kingvpn.king_vpn;

/*
 * NOT COMPILED. Written against the public Android Keystore API (android.security.keystore, minSdk 23).
 * The Android SDK is not available in this environment, so this file is kept OUT of android_src and out
 * of every Java check. It must be compiled and tested on a device before it is wired into the app.
 *
 * The AES key is generated inside AndroidKeyStore, cannot be exported, and requires GCM with no padding.
 * No key material is written to a file, a SharedPreferences entry or the source tree.
 */
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class KingAndroidKeystoreProvider implements KingKeyProvider {

    private static final String ALIAS = "king_config_key_v1";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";

    @Override
    public SecretKey key() throws KingStorageException {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            if (!ks.containsAlias(ALIAS)) {
                generate();
            }
            SecretKey k = (SecretKey) ks.getKey(ALIAS, null);
            if (k == null) {
                throw new KingStorageException("keystore key unavailable");
            }
            return k;
        } catch (KingStorageException e) {
            throw e;
        } catch (Exception e) {
            throw new KingStorageException("keystore unavailable");
        }
    }

    private static void generate() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        g.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build());
        g.generateKey();
    }

    @Override
    public String keyLabel() {
        return "android-keystore:" + ALIAS;
    }
}
