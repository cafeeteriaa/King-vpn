package com.kingvpn.king_vpn;

/*
 * NOT COMPILED IN CI AND NOT DEVICE-VERIFIED. Android Keystore HMAC authenticator for recovery checkpoints.
 * The HMAC key is generated inside AndroidKeyStore and cannot be exported; this class only asks Keystore to compute
 * tags, so no key bytes exist in the app's memory, files, SharedPreferences or source. KingAndroidKeystoreProvider
 * (AES-GCM for config storage) is a different key and is not used here: an AndroidKeyStore AES key returns null from
 * getEncoded(), so it cannot feed the raw-byte MAC path.
 * Before it is wired into the app it must be built against the real SDK and tested on a device: key generation,
 * tag stability across restarts, behaviour after the key is deleted, and the fail-closed path.
 */
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

public final class KingAndroidHmacCheckpointMac implements KingCheckpointMac {

    private static final String ALIAS = "king_checkpoint_mac_v1";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";

    @Override
    public String tag(String text) throws KingStorageException {
        try {
            Mac m = Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256);
            m.init(key());
            return KingCursorCodec.hex(m.doFinal(text.getBytes(StandardCharsets.UTF_8)));
        } catch (KingStorageException e) {
            throw e;
        } catch (Exception e) {
            throw new KingStorageException("checkpoint key unavailable");
        }
    }

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (!ks.containsAlias(ALIAS)) {
            generate();
        }
        SecretKey k = (SecretKey) ks.getKey(ALIAS, null);
        if (k == null) {
            throw new KingStorageException("checkpoint key unavailable");
        }
        return k;
    }

    private static void generate() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE);
        g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build());
        g.generateKey();
    }

    @Override
    public String label() {
        return "android-keystore-hmac:" + ALIAS;
    }
}
