package com.kingvpn.king_vpn;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Non-exportable AES-256 key provider backed exclusively by Android Keystore. */
public final class KingAndroidKeystoreProvider implements KingKeyProvider {
    private static final String ALIAS = "king_config_key_v1";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final Object KEY_LOCK = new Object();

    @Override
    public SecretKey key() throws KingStorageException {
        synchronized (KEY_LOCK) {
            try {
                KeyStore store = KeyStore.getInstance(ANDROID_KEYSTORE);
                store.load(null);
                if (!store.containsAlias(ALIAS)) {
                    generate();
                    store.load(null);
                }
                SecretKey key = (SecretKey) store.getKey(ALIAS, null);
                if (key == null || !"AES".equals(key.getAlgorithm())) {
                    throw new KingStorageException("Android Keystore AES key unavailable");
                }
                byte[] encoded = key.getEncoded();
                if (encoded != null && encoded.length != 32) {
                    throw new KingStorageException("Android Keystore key is not AES-256");
                }
                return key;
            } catch (KingStorageException failure) {
                throw failure;
            } catch (Exception failure) {
                throw new KingStorageException("Android Keystore unavailable");
            }
        }
    }

    private static void generate() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build());
        generator.generateKey();
    }

    @Override
    public String keyLabel() {
        return "android-keystore:" + ALIAS;
    }
}
