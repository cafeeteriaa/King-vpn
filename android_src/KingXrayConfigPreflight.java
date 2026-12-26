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
            if (!root.containsKey(section)) continue;
            Object value = root.get(section);
            if (value == null) return "Xray section " + section + " must not be null";
            if (("inbounds".equals(section) || "outbounds".equals(section))
                    && !(value instanceof List)) {
                return "Xray section " + section + " must be an array";
            }
            if (!("inbounds".equals(section) || "outbounds".equals(section))
                    && !(value instanceof Map)) {
                return "Xray section " + section + " must be an object";
            }
            if ("inbounds".equals(section) || "outbounds".equals(section)) {
                List<?> entries = (List<?>) value;
                for (int i = 0; i < entries.size(); i++) {
                    if (!(entries.get(i) instanceof Map)) {
                        return "Xray " + section + "[" + i + "] must be an object";
                    }
                    Map<?, ?> entry = (Map<?, ?>) entries.get(i);
                    Object protocol = entry.get("protocol");
                    if (!(protocol instanceof String) || ((String) protocol).trim().isEmpty()) {
                        return "Xray " + section + "[" + i + "].protocol must be a non-empty string";
                    }
                    if (entry.containsKey("settings") && !(entry.get("settings") instanceof Map)) {
                        return "Xray " + section + "[" + i + "].settings must be an object";
                    }
                    if (entry.containsKey("streamSettings")
                            && !(entry.get("streamSettings") instanceof Map)) {
                        return "Xray " + section + "[" + i + "].streamSettings must be an object";
                    }
                    if (entry.containsKey("tag")
                            && (!(entry.get("tag") instanceof String)
                                || ((String) entry.get("tag")).trim().isEmpty())) {
                        return "Xray " + section + "[" + i + "].tag must be a non-empty string";
                    }
                    for (String objectField : new String[] {"sniffing", "allocate",
                            "proxySettings", "mux"}) {
                        if (entry.containsKey(objectField)
                                && !(entry.get(objectField) instanceof Map)) {
                            return "Xray " + section + "[" + i + "]." + objectField
                                    + " must be an object";
                        }
                    }
                    for (String stringField : new String[] {"listen", "sendThrough"}) {
                        if (entry.containsKey(stringField)
                                && !(entry.get(stringField) instanceof String)) {
                            return "Xray " + section + "[" + i + "]." + stringField
                                    + " must be a string";
                        }
                    }
                    Object streamSettings = entry.get("streamSettings");
                    if (streamSettings instanceof Map) {
                        Map<?, ?> stream = (Map<?, ?>) streamSettings;
                        for (String stringField : new String[] {"network", "security"}) {
                            if (stream.containsKey(stringField)
                                    && !(stream.get(stringField) instanceof String)) {
                                return "Xray " + section + "[" + i
                                        + "].streamSettings." + stringField + " must be a string";
                            }
                        }
                        for (String objectField : new String[] {"sockopt", "tlsSettings",
                                "realitySettings", "wsSettings", "grpcSettings", "kcpSettings",
                                "tcpSettings", "httpSettings", "httpupgradeSettings",
                                "splithttpSettings", "quicSettings", "dsSettings"}) {
                            if (stream.containsKey(objectField)
                                    && !(stream.get(objectField) instanceof Map)) {
                                return "Xray " + section + "[" + i
                                        + "].streamSettings." + objectField + " must be an object";
                            }
                        }
                    }
                }
            } else if ("routing".equals(section)) {
                Object rules = ((Map<?, ?>) value).get("rules");
                if (rules != null) {
                    if (!(rules instanceof List)) return "Xray routing.rules must be an array";
                    List<?> entries = (List<?>) rules;
                    for (int i = 0; i < entries.size(); i++) {
                        if (!(entries.get(i) instanceof Map)) {
                            return "Xray routing.rules[" + i + "] must be an object";
                        }
                        Map<?, ?> rule = (Map<?, ?>) entries.get(i);
                        for (String field : new String[] {"inboundTag", "domain", "ip", "protocol"}) {
                            if (rule.containsKey(field) && !isStringList(rule.get(field))) {
                                return "Xray routing.rules[" + i + "]." + field
                                        + " must be an array of strings";
                            }
                        }
                        for (String field : new String[] {"type", "outboundTag", "balancerTag",
                                "network", "port", "attrs"}) {
                            if (rule.containsKey(field) && !(rule.get(field) instanceof String)) {
                                return "Xray routing.rules[" + i + "]." + field + " must be a string";
                            }
                        }
                        if (rule.containsKey("ruleTag") && !(rule.get("ruleTag") instanceof String)) {
                            return "Xray routing.rules[" + i + "].ruleTag must be a string";
                        }
                    }
                }
            } else if ("dns".equals(section)) {
                Map<?, ?> dns = (Map<?, ?>) value;
                Object servers = dns.get("servers");
                if (servers != null) {
                    if (!(servers instanceof List)) return "Xray dns.servers must be an array";
                    List<?> entries = (List<?>) servers;
                    for (int i = 0; i < entries.size(); i++) {
                        if (!(entries.get(i) instanceof String) && !(entries.get(i) instanceof Map)) {
                            return "Xray dns.servers[" + i + "] must be a string or object";
                        }
                    }
                }
                Object hosts = dns.get("hosts");
                if (hosts != null && !(hosts instanceof Map)) {
                    return "Xray dns.hosts must be an object";
                }
            }
        }
        return "";
    }

    private static boolean isStringList(Object value) {
        if (!(value instanceof List)) return false;
        for (Object item : (List<?>) value) {
            if (!(item instanceof String)) return false;
        }
        return true;
    }

    private static String safeMessage(Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.trim().isEmpty()) return failure.getClass().getSimpleName();
        return message.length() <= 160 ? message : message.substring(0, 160);
    }
}
