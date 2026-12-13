package com.kingvpn.king_vpn;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/**
 * Local integrity protection for service-originated runtime evidence.
 * This is not hardware attestation and does not prove device integrity,
 * TUN accounting, network-path correctness, or absence of traffic leaks.
 */
public final class KingRuntimeEvidenceAuthenticator {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "king.runtime.evidence.hmac.v1";
    private static final String ALGORITHM = "HmacSHA256";
    private static final String FORMAT = "KING-HMAC-SHA256-V1";
    private static volatile SecretKey cachedKey;

    private KingRuntimeEvidenceAuthenticator() {}

    public static Map<String, Object> sign(Context context, Map<String, Object> evidence) {
        try {
            Map<String, Object> payload = new LinkedHashMap<>(evidence);
            payload.remove("evidenceAuth");
            byte[] mac = mac(getOrCreateKey(), canonical(payload));
            Map<String, Object> auth = new LinkedHashMap<>();
            auth.put("format", FORMAT);
            auth.put("keyAlias", ALIAS);
            auth.put("mac", Base64.encodeToString(mac, Base64.NO_WRAP));
            Map<String, Object> signed = new LinkedHashMap<>(payload);
            signed.put("evidenceAuth", auth);
            return signed;
        } catch (Exception | LinkageError e) {
            // Preserve the evidence event, but never label it authenticated.
            return new LinkedHashMap<>(evidence);
        }
    }

    public static boolean verify(Context context, Map<?, ?> evidence) {
        if (evidence == null) return false;
        try {
            Object rawAuth = evidence.get("evidenceAuth");
            if (!(rawAuth instanceof Map)) return false;
            Map<?, ?> auth = (Map<?, ?>) rawAuth;
            if (!FORMAT.equals(auth.get("format")) || !ALIAS.equals(auth.get("keyAlias"))) {
                return false;
            }
            Object encoded = auth.get("mac");
            if (!(encoded instanceof String)) return false;
            byte[] supplied = Base64.decode((String) encoded, Base64.DEFAULT);
            if (supplied.length != 32) return false;

            Map<String, Object> payload = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : evidence.entrySet()) {
                if (!(entry.getKey() instanceof String)) return false;
                String key = (String) entry.getKey();
                if (!"evidenceAuth".equals(key)) payload.put(key, entry.getValue());
            }
            byte[] expected = mac(getOrCreateKey(), canonical(payload));
            return java.security.MessageDigest.isEqual(expected, supplied);
        } catch (Exception | LinkageError e) {
            return false;
        }
    }

    private static synchronized SecretKey getOrCreateKey() throws Exception {
        if (cachedKey != null) return cachedKey;
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        Key existing = store.getKey(ALIAS, null);
        if (existing instanceof SecretKey) {
            cachedKey = (SecretKey) existing;
            return cachedKey;
        }

        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .build();
        generator.init(spec);
        cachedKey = generator.generateKey();
        return cachedKey;
    }

    private static byte[] mac(SecretKey key, byte[] payload) throws Exception {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(key);
        return mac.doFinal(payload);
    }

    private static byte[] canonical(Object value) {
        return canonicalValue(value).getBytes(StandardCharsets.UTF_8);
    }

    private static String canonicalValue(Object value) {
        if (value == null) return "null";
        if (value instanceof String || value instanceof Character) {
            return org.json.JSONObject.quote(String.valueOf(value));
        }
        if (value instanceof Boolean) return value.toString();
        if (value instanceof Number) {
            if (value instanceof Double && !Double.isFinite((Double) value)) return "null";
            if (value instanceof Float && !Float.isFinite((Float) value)) return "null";
            return value.toString();
        }
        if (value instanceof Map) {
            Map<?, ?> map = (Map<?, ?>) value;
            List<String> keys = new ArrayList<>();
            for (Object key : map.keySet()) {
                if (!(key instanceof String)) throw new IllegalArgumentException("Non-string JSON key");
                keys.add((String) key);
            }
            Collections.sort(keys);
            StringBuilder out = new StringBuilder("{");
            boolean first = true;
            for (String key : keys) {
                if (!first) out.append(',');
                first = false;
                out.append(org.json.JSONObject.quote(key)).append(':')
                        .append(canonicalValue(map.get(key)));
            }
            return out.append('}').toString();
        }
        if (value instanceof Iterable) {
            StringBuilder out = new StringBuilder("[");
            boolean first = true;
            for (Object item : (Iterable<?>) value) {
                if (!first) out.append(',');
                first = false;
                out.append(canonicalValue(item));
            }
            return out.append(']').toString();
        }
        if (value.getClass().isArray()) {
            throw new IllegalArgumentException("Array type is not supported in evidence JSON");
        }
        throw new IllegalArgumentException("Unsupported evidence value: " + value.getClass());
    }
}
