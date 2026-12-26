package com.kingvpn.king_vpn;

import java.util.List;
import java.util.Map;

/**
 * Syntax-only admission check for Xray JSON before crossing the JNI boundary.
 * It deliberately preserves unknown Xray fields and does not claim that a config
 * is supported by, or operational in, the native runtime.
 */
public final class KingXrayConfigPreflight {
    private KingXrayConfigPreflight() {
        throw new AssertionError("no instances");
    }

    /** Returns an empty string when the document is a JSON object with valid section shapes. */
    public static String validate(String json) {
        if (json == null || json.trim().isEmpty()) return "empty Xray configuration";
        final Object parsed;
        try {
            parsed = KingJsonParser.parse(json);
        } catch (RuntimeException invalidJson) {
            return "invalid Xray JSON: " + safeMessage(invalidJson);
        }
        if (!(parsed instanceof Map)) return "Xray configuration root must be an object";
        Map<?, ?> root = (Map<?, ?>) parsed;
        for (String section : new String[] {"inbounds", "outbounds", "routing", "dns",
                "policy", "stats", "api", "log", "observatory", "burstObservatory"}) {
            Object value = root.get(section);
            if (value == null) continue;
            if (("inbounds".equals(section) || "outbounds".equals(section))
                    && !(value instanceof List)) {
                return "Xray section " + section + " must be an array";
            }
            if (!("inbounds".equals(section) || "outbounds".equals(section))
                    && !(value instanceof Map)) {
                return "Xray section " + section + " must be an object";
            }
        }
        return "";
    }

    private static String safeMessage(Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.trim().isEmpty()) return failure.getClass().getSimpleName();
        return message.length() <= 160 ? message : message.substring(0, 160);
    }
}
