package com.kingvpn.king_vpn;

import java.math.BigDecimal;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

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
                Set<String> entryTags = new HashSet<>();
                for (int i = 0; i < entries.size(); i++) {
                    if (!(entries.get(i) instanceof Map)) {
                        return "Xray " + section + "[" + i + "] must be an object";
                    }
                    Map<?, ?> entry = (Map<?, ?>) entries.get(i);
                    if (entry.containsKey("tag")
                            && (!(entry.get("tag") instanceof String)
                                || ((String) entry.get("tag")).trim().isEmpty())) {
                        return "Xray " + section + "[" + i + "].tag must be a non-empty string";
                    }
                    if (entry.get("tag") instanceof String
                            && !entryTags.add((String) entry.get("tag"))) {
                        return "Xray " + section + "[" + i
                                + "].tag duplicates another " + section + " tag";
                    }
                    Object protocol = entry.get("protocol");
                    if (!(protocol instanceof String) || ((String) protocol).trim().isEmpty()) {
                        return "Xray " + section + "[" + i + "].protocol must be a non-empty string";
                    }
                    Object settingsValue = entry.get("settings");
                    if (entry.containsKey("settings") && !(settingsValue instanceof Map)) {
                        return "Xray " + section + "[" + i + "].settings must be an object";
                    }
                    if (settingsValue instanceof Map) {
                        String protocolName = ((String) protocol).trim().toLowerCase(java.util.Locale.ROOT);
                        Map<?, ?> settings = (Map<?, ?>) settingsValue;
                        if ("wireguard".equals(protocolName) && "outbounds".equals(section)) {
                            Object secretKey = settings.get("secretKey");
                            if (!(secretKey instanceof String)
                                    || ((String) secretKey).trim().isEmpty()) {
                                return "Xray outbounds[" + i
                                        + "].settings.secretKey must be a non-empty string";
                            }
                            Object peersValue = settings.get("peers");
                            if (!(peersValue instanceof List) || ((List<?>) peersValue).isEmpty()) {
                                return "Xray outbounds[" + i
                                        + "].settings.peers must be a non-empty array";
                            }
                            if (settings.containsKey("address")) {
                                Object addressesValue = settings.get("address");
                                if (!isStringList(addressesValue)) {
                                    return "Xray outbounds[" + i
                                            + "].settings.address must be an array of strings";
                                }
                                List<?> addresses = (List<?>) addressesValue;
                                for (int address = 0; address < addresses.size(); address++) {
                                    if (((String) addresses.get(address)).trim().isEmpty()) {
                                        return "Xray outbounds[" + i
                                                + "].settings.address[" + address + "] must not be empty";
                                    }
                                }
                            }
                        }
                        if ("freedom".equals(protocolName) && "outbounds".equals(section)) {
                            for (String field : new String[] {"domainStrategy", "redirect"}) {
                                if (settings.containsKey(field)
                                        && (!(settings.get(field) instanceof String)
                                            || ((String) settings.get(field)).trim().isEmpty())) {
                                    return "Xray outbounds[" + i + "].settings." + field
                                            + " must be a non-empty string";
                                }
                            }
                        }
                        String[] arrayFields = "inbounds".equals(section)
                                ? inboundArrayFields(protocolName) : outboundArrayFields(protocolName);
                        for (String field : arrayFields) {
                            if (settings.containsKey(field) && !(settings.get(field) instanceof List)) {
                                return "Xray " + section + "[" + i + "].settings." + field
                                        + " must be an array";
                            }
                            if (settings.get(field) instanceof List) {
                                List<?> values = (List<?>) settings.get(field);
                                for (int item = 0; item < values.size(); item++) {
                                    if (!(values.get(item) instanceof Map)) {
                                        return "Xray " + section + "[" + i + "].settings."
                                                + field + "[" + item + "] must be an object";
                                    }
                                    Map<?, ?> endpoint = (Map<?, ?>) values.get(item);
                                    String endpointError = validateEndpoint(endpoint, section, i, field, item);
                                    if (endpointError != null) return endpointError;
                                    if ("vnext".equals(field) || "servers".equals(field)) {
                                        if ("servers".equals(field)) {
                                            String[] requiredServerFields;
                                            if ("trojan".equals(protocolName)) {
                                                requiredServerFields = new String[] {"password"};
                                            } else if ("shadowsocks".equals(protocolName)) {
                                                requiredServerFields = new String[] {"method", "password"};
                                            } else {
                                                requiredServerFields = new String[0];
                                            }
                                            for (String required : requiredServerFields) {
                                                Object credential = endpoint.get(required);
                                                if (!(credential instanceof String)
                                                        || ((String) credential).trim().isEmpty()) {
                                                    return "Xray " + section + "[" + i
                                                            + "].settings." + field + "[" + item + "]."
                                                            + required + " must be a non-empty string";
                                                }
                                            }
                                        }
                                        Object usersValue = endpoint.get("users");
                                        if ("vnext".equals(field)
                                                && (!(usersValue instanceof List) || ((List<?>) usersValue).isEmpty())) {
                                            return "Xray " + section + "[" + i
                                                    + "].settings." + field + "[" + item
                                                    + "].users must be a non-empty array";
                                        }
                                        if (endpoint.containsKey("users")) {
                                            if (!(usersValue instanceof List)) {
                                                return "Xray " + section + "[" + i
                                                        + "].settings." + field + "[" + item + "].users must be an array";
                                            }
                                            List<?> users = (List<?>) usersValue;
                                            for (int user = 0; user < users.size(); user++) {
                                                if (!(users.get(user) instanceof Map)) {
                                                    return "Xray " + section + "[" + i
                                                            + "].settings." + field + "[" + item
                                                            + "].users[" + user + "] must be an object";
                                                }
                                                Map<?, ?> userConfig = (Map<?, ?>) users.get(user);
                                                String userError = validateUser(userConfig,
                                                        section, i, field, item, user);
                                                if (userError != null) return userError;
                                                if ("servers".equals(field)
                                                        && ("socks".equals(protocolName)
                                                            || "http".equals(protocolName))) {
                                                    for (String credential : new String[] {"user", "pass"}) {
                                                        Object credentialValue = userConfig.get(credential);
                                                        if (!(credentialValue instanceof String)
                                                                || ((String) credentialValue).trim().isEmpty()) {
                                                            return "Xray " + section + "[" + i
                                                                    + "].settings." + field + "[" + item
                                                                    + "].users[" + user + "]." + credential
                                                                    + " must be a non-empty string";
                                                        }
                                                    }
                                                }
                                                if ("vnext".equals(field)) {
                                                    Object userId = userConfig.get("id");
                                                    if (!(userId instanceof String)
                                                            || ((String) userId).trim().isEmpty()) {
                                                        return "Xray " + section + "[" + i
                                                                + "].settings." + field + "[" + item
                                                                + "].users[" + user + "].id must be a non-empty string";
                                                    }
                                                    if ("vless".equals(protocolName)) {
                                                        Object encryption = userConfig.get("encryption");
                                                        if (!(encryption instanceof String)
                                                                || ((String) encryption).trim().isEmpty()) {
                                                            return "Xray " + section + "[" + i
                                                                    + "].settings." + field + "[" + item
                                                                    + "].users[" + user
                                                                    + "].encryption must be a non-empty string";
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if ("inbounds".equals(section)) {
                            if (settings.containsKey("accounts") && !(settings.get("accounts") instanceof List)) {
                                return "Xray " + section + "[" + i + "].settings.accounts must be an array";
                            }
                            if (settings.containsKey("accounts")) {
                                List<?> accounts = (List<?>) settings.get("accounts");
                                for (int account = 0; account < accounts.size(); account++) {
                                    if (!(accounts.get(account) instanceof Map)) {
                                        return "Xray " + section + "[" + i
                                                + "].settings.accounts[" + account + "] must be an object";
                                    }
                                    Map<?, ?> accountConfig = (Map<?, ?>) accounts.get(account);
                                    String accountError = validateUser(accountConfig,
                                            section, i, "accounts", 0, account);
                                    if (accountError != null) return accountError;
                                    if ("socks".equals(protocolName) || "http".equals(protocolName)) {
                                        for (String credential : new String[] {"user", "pass"}) {
                                            Object credentialValue = accountConfig.get(credential);
                                            if (!(credentialValue instanceof String)
                                                    || ((String) credentialValue).trim().isEmpty()) {
                                                return "Xray " + section + "[" + i
                                                        + "].settings.accounts[" + account + "]."
                                                        + credential + " must be a non-empty string";
                                            }
                                        }
                                    }
                                }
                            }
                            if (settings.containsKey("clients") && !(settings.get("clients") instanceof List)) {
                                return "Xray " + section + "[" + i + "].settings.clients must be an array";
                            }
                            if (settings.containsKey("clients")) {
                                List<?> clients = (List<?>) settings.get("clients");
                                for (int client = 0; client < clients.size(); client++) {
                                    if (!(clients.get(client) instanceof Map)) {
                                        return "Xray " + section + "[" + i
                                                + "].settings.clients[" + client + "] must be an object";
                                    }
                                    Map<?, ?> clientConfig = (Map<?, ?>) clients.get(client);
                                    String clientError = validateUser(clientConfig,
                                            section, i, "clients", 0, client);
                                    if (clientError != null) return clientError;
                                    String[] requiredClientFields;
                                    if ("vless".equals(protocolName) || "vmess".equals(protocolName)) {
                                        requiredClientFields = new String[] {"id"};
                                    } else if ("trojan".equals(protocolName)) {
                                        requiredClientFields = new String[] {"password"};
                                    } else if ("shadowsocks".equals(protocolName)) {
                                        requiredClientFields = new String[] {"method", "password"};
                                    } else {
                                        requiredClientFields = new String[0];
                                    }
                                    for (String required : requiredClientFields) {
                                        Object credential = clientConfig.get(required);
                                        if (!(credential instanceof String)
                                                || ((String) credential).trim().isEmpty()) {
                                            return "Xray " + section + "[" + i
                                                    + "].settings.clients[" + client + "]."
                                                    + required + " must be a non-empty string";
                                        }
                                    }
                                }
                            }
                        } else {
                            String[] objectFields = outboundObjectFields(protocolName);
                            for (String field : objectFields) {
                                if (settings.containsKey(field) && !(settings.get(field) instanceof Map)) {
                                    return "Xray " + section + "[" + i + "].settings." + field
                                            + " must be an object";
                                }
                            }
                            for (String field : new String[] {"decryption", "domainStrategy", "redirect"}) {
                                if (settings.containsKey(field) && !(settings.get(field) instanceof String)) {
                                    return "Xray " + section + "[" + i + "].settings." + field
                                            + " must be a string";
                                }
                                if (settings.containsKey(field)
                                        && ((String) settings.get(field)).trim().isEmpty()) {
                                    return "Xray " + section + "[" + i + "].settings." + field
                                            + " must not be empty";
                                }
                            }
                        }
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
                        if (entry.containsKey(stringField)) {
                            Object bindValue = entry.get(stringField);
                            if (!(bindValue instanceof String)
                                    || ((String) bindValue).trim().isEmpty()) {
                                return "Xray " + section + "[" + i + "]." + stringField
                                        + " must be a non-empty string";
                            }
                        }
                    }
                    String inboundOptionError = validateEntryOptions(entry, section, i);
                    if (inboundOptionError != null) return inboundOptionError;
                    Object streamSettings = entry.get("streamSettings");
                    if (entry.containsKey("streamSettings") && !(streamSettings instanceof Map)) {
                        return "Xray " + section + "[" + i
                                + "].streamSettings must be an object";
                    }
                    if (streamSettings instanceof Map) {
                        Map<?, ?> stream = (Map<?, ?>) streamSettings;
                        for (String stringField : new String[] {"network", "security"}) {
                            if (stream.containsKey(stringField)) {
                                Object setting = stream.get(stringField);
                                if (!(setting instanceof String)
                                        || ((String) setting).trim().isEmpty()) {
                                    return "Xray " + section + "[" + i
                                            + "].streamSettings." + stringField
                                            + " must be a non-empty string";
                                }
                            }
                        }
                        for (String objectField : new String[] {"sockopt", "tlsSettings",
                                "realitySettings", "wsSettings", "grpcSettings", "kcpSettings",
                                "tcpSettings", "httpSettings", "httpupgradeSettings",
                                "splithttpSettings", "xhttpSettings", "quicSettings", "dsSettings"}) {
                            if (stream.containsKey(objectField)
                                    && !(stream.get(objectField) instanceof Map)) {
                                return "Xray " + section + "[" + i
                                        + "].streamSettings." + objectField + " must be an object";
                            }
                        }
                        for (String objectField : new String[] {"sockopt", "tlsSettings",
                                "realitySettings", "wsSettings", "grpcSettings", "kcpSettings",
                                "tcpSettings", "httpSettings", "httpupgradeSettings",
                                "splithttpSettings", "xhttpSettings", "quicSettings", "dsSettings"}) {
                            Object option = stream.get(objectField);
                            if (option instanceof Map) {
                                String optionError = validateStreamOption((Map<?, ?>) option,
                                        section, i, objectField);
                                if (optionError != null) return optionError;
                            }
                        }
                    }
                }
            } else if ("api".equals(section)) {
                Map<?, ?> api = (Map<?, ?>) value;
                if (api.containsKey("tag")
                        && (!(api.get("tag") instanceof String)
                            || ((String) api.get("tag")).trim().isEmpty())) {
                    return "Xray api.tag must be a non-empty string";
                }
                if (api.containsKey("services")) {
                    if (!isStringList(api.get("services"))) {
                        return "Xray api.services must be an array of strings";
                    }
                    List<?> services = (List<?>) api.get("services");
                    for (int service = 0; service < services.size(); service++) {
                        if (((String) services.get(service)).trim().isEmpty()) {
                            return "Xray api.services[" + service + "] must not be empty";
                        }
                    }
                }
            } else if ("routing".equals(section)) {
                Map<?, ?> routing = (Map<?, ?>) value;
                for (String field : new String[] {"domainStrategy", "domainMatcher"}) {
                    if (routing.containsKey(field)
                            && (!(routing.get(field) instanceof String)
                                || ((String) routing.get(field)).trim().isEmpty())) {
                        return "Xray routing." + field + " must be a non-empty string";
                    }
                }
                Object balancersValue = routing.get("balancers");
                Set<String> balancerTags = new HashSet<>();
                if (routing.containsKey("balancers")) {
                    if (!(balancersValue instanceof List)) return "Xray routing.balancers must be an array";
                    List<?> balancers = (List<?>) balancersValue;
                    for (int i = 0; i < balancers.size(); i++) {
                        if (!(balancers.get(i) instanceof Map)) {
                            return "Xray routing.balancers[" + i + "] must be an object";
                        }
                        Map<?, ?> balancer = (Map<?, ?>) balancers.get(i);
                        Object balancerTag = balancer.get("tag");
                        if (!(balancerTag instanceof String)
                                || ((String) balancerTag).trim().isEmpty()) {
                            return "Xray routing.balancers[" + i
                                    + "].tag must be a non-empty string";
                        }
                        String declaredBalancerTag = (String) balancerTag;
                        if (!balancerTags.add(declaredBalancerTag)) {
                            return "Xray routing.balancers[" + i
                                    + "].tag duplicates another balancer tag";
                        }
                        for (String field : new String[] {"tag", "fallbackTag"}) {
                            if (balancer.containsKey(field)
                                    && (!(balancer.get(field) instanceof String)
                                        || ((String) balancer.get(field)).trim().isEmpty())) {
                                return "Xray routing.balancers[" + i + "]." + field
                                        + " must be a non-empty string";
                            }
                        }
                        // A configured fallback is an outbound reference, not a
                        // free-form label. Validate it when the outbound table is
                        // present while keeping partial/forward-built configs valid.
                        if (balancer.containsKey("fallbackTag")
                                && balancer.containsKey("selector")
                                && isStringList(balancer.get("selector"))
                                && root.get("outbounds") instanceof List) {
                            String fallbackTag = (String) balancer.get("fallbackTag");
                            List<?> selectors = (List<?>) balancer.get("selector");
                            Set<String> uniqueSelectors = new HashSet<>();
                            for (int selectorIndex = 0; selectorIndex < selectors.size(); selectorIndex++) {
                                String selectorValue = (String) selectors.get(selectorIndex);
                                if (!uniqueSelectors.add(selectorValue)) {
                                    return "Xray routing.balancers[" + i
                                            + "].selector[" + selectorIndex
                                            + "] duplicates another selector";
                                }
                            }
                            for (int selectorIndex = 0; selectorIndex < selectors.size();
                                    selectorIndex++) {
                                String selectorPrefix = (String) selectors.get(selectorIndex);
                                if (fallbackTag.startsWith(selectorPrefix)) {
                                    return "Xray routing.balancers[" + i
                                            + "].fallbackTag must not match its own selector";
                                }
                            }
                        }
                        if (balancer.containsKey("fallbackTag")
                                && root.get("outbounds") instanceof List) {
                            String fallbackTag = (String) balancer.get("fallbackTag");
                            boolean fallbackFound = false;
                            for (Object outboundValue : (List<?>) root.get("outbounds")) {
                                if (!(outboundValue instanceof Map)) continue;
                                Object outboundTag = ((Map<?, ?>) outboundValue).get("tag");
                                if (fallbackTag.equals(outboundTag)) {
                                    fallbackFound = true;
                                    break;
                                }
                            }
                            if (!fallbackFound) {
                                return "Xray routing.balancers[" + i
                                        + "].fallbackTag does not match a declared outbound tag";
                            }
                        }
                        if (balancer.containsKey("selector")) {
                            if (!isStringList(balancer.get("selector"))) {
                                return "Xray routing.balancers[" + i
                                        + "].selector must be an array of strings";
                            }
                            List<?> selectors = (List<?>) balancer.get("selector");
                            if (selectors.isEmpty()) {
                                return "Xray routing.balancers[" + i
                                        + "].selector must contain at least one outbound tag";
                            }
                            for (int selector = 0; selector < selectors.size(); selector++) {
                                String selectorPrefix = (String) selectors.get(selector);
                                if (selectorPrefix.trim().isEmpty()) {
                                    return "Xray routing.balancers[" + i + "].selector["
                                            + selector + "] must not be empty";
                                }
                                Object declaredOutbounds = root.get("outbounds");
                                if (declaredOutbounds instanceof List) {
                                    boolean matched = false;
                                    for (Object outboundValue : (List<?>) declaredOutbounds) {
                                        if (!(outboundValue instanceof Map)) continue;
                                        Object outboundTag = ((Map<?, ?>) outboundValue).get("tag");
                                        if (outboundTag instanceof String
                                                && ((String) outboundTag).startsWith(selectorPrefix)) {
                                            matched = true;
                                            break;
                                        }
                                    }
                                    if (!matched) {
                                        return "Xray routing.balancers[" + i + "].selector["
                                                + selector + "] does not match any declared outbound tag prefix";
                                    }
                                }
                            }
                        }
                        if (balancer.containsKey("strategy")) {
                            Object strategyValue = balancer.get("strategy");
                            if (!(strategyValue instanceof Map)) {
                                return "Xray routing.balancers[" + i + "].strategy must be an object";
                            }
                            Map<?, ?> strategy = (Map<?, ?>) strategyValue;
                            if (strategy.containsKey("type")
                                    && (!(strategy.get("type") instanceof String)
                                        || ((String) strategy.get("type")).trim().isEmpty())) {
                                return "Xray routing.balancers[" + i + "].strategy.type must be a non-empty string";
                            }
                            if (strategy.containsKey("settings")
                                    && !(strategy.get("settings") instanceof Map)) {
                                return "Xray routing.balancers[" + i + "].strategy.settings must be an object";
                            }
                        }
                    }
                }
                // Preserve forward-compatible Xray domainStrategy values. The
                // structural type check above still rejects non-string values.
                Object rules = routing.get("rules");
                if (routing.containsKey("rules")) {
                    if (!(rules instanceof List)) return "Xray routing.rules must be an array";
                    List<?> entries = (List<?>) rules;
                    for (int i = 0; i < entries.size(); i++) {
                        if (!(entries.get(i) instanceof Map)) {
                            return "Xray routing.rules[" + i + "] must be an object";
                        }
                        Map<?, ?> rule = (Map<?, ?>) entries.get(i);
                        for (String field : new String[] {"inboundTag", "domain", "ip",
                                "protocol", "source", "user"}) {
                            if (rule.containsKey(field)) {
                                Object values = rule.get(field);
                                if (!isStringList(values)) {
                                    return "Xray routing.rules[" + i + "]." + field
                                            + " must be an array of strings";
                                }
                                List<?> strings = (List<?>) values;
                                for (int item = 0; item < strings.size(); item++) {
                                    if (((String) strings.get(item)).trim().isEmpty()) {
                                        return "Xray routing.rules[" + i + "]." + field
                                                + "[" + item + "] must not be empty";
                                    }
                                }
                            }
                        }
                        if (rule.containsKey("outboundTag") && rule.containsKey("balancerTag")) {
                            return "Xray routing.rules[" + i
                                    + "] must not define both outboundTag and balancerTag";
                        }
                        for (String referenceField : new String[] {"outboundTag"}) {
                            if (rule.containsKey(referenceField)) {
                                Object target = rule.get(referenceField);
                                if (!(target instanceof String)
                                        || ((String) target).trim().isEmpty()) {
                                    return "Xray routing.rules[" + i + "]." + referenceField
                                            + " must be a non-empty string";
                                }
                                Object declaredOutbounds = root.get("outbounds");
                                if (declaredOutbounds instanceof List) {
                                    boolean foundTarget = false;
                                    for (Object outboundValue : (List<?>) declaredOutbounds) {
                                        if (!(outboundValue instanceof Map)) continue;
                                        Object outboundTag = ((Map<?, ?>) outboundValue).get("tag");
                                        if (target.equals(outboundTag)) {
                                            foundTarget = true;
                                            break;
                                        }
                                    }
                                    if (!foundTarget) {
                                        return "Xray routing.rules[" + i + "]." + referenceField
                                                + " does not match a declared outbound tag";
                                    }
                                }
                            }
                        }
                        Object inboundTargets = rule.get("inboundTag");
                        if (inboundTargets instanceof List && root.get("inbounds") instanceof List) {
                            List<?> declaredInbounds = (List<?>) root.get("inbounds");
                            for (int targetIndex = 0; targetIndex < ((List<?>) inboundTargets).size();
                                    targetIndex++) {
                                String targetTag = (String) ((List<?>) inboundTargets).get(targetIndex);
                                boolean foundInbound = false;
                                for (Object inboundValue : declaredInbounds) {
                                    if (!(inboundValue instanceof Map)) continue;
                                    Object inboundTag = ((Map<?, ?>) inboundValue).get("tag");
                                    if (targetTag.equals(inboundTag)) {
                                        foundInbound = true;
                                        break;
                                    }
                                }
                                if (!foundInbound) {
                                    return "Xray routing.rules[" + i + "].inboundTag["
                                            + targetIndex + "] does not match a declared inbound tag";
                                }
                            }
                        }
                        for (String field : new String[] {"network"}) {
                            Object networkValue = rule.get(field);
                            if (networkValue instanceof String) {
                                String network = ((String) networkValue).trim();
                                if (network.isEmpty()) {
                                    return "Xray routing.rules[" + i + "].network must not be empty";
                                }
                                String[] transports = network.split(",", -1);
                                Set<String> seenTransports = new HashSet<String>();
                                for (int transportIndex = 0; transportIndex < transports.length;
                                        transportIndex++) {
                                    String transport = transports[transportIndex].trim();
                                    if (!("tcp".equals(transport) || "udp".equals(transport))) {
                                        return "Xray routing.rules[" + i + "].network["
                                                + transportIndex + "] must be tcp or udp";
                                    }
                                    if (!seenTransports.add(transport)) {
                                        return "Xray routing.rules[" + i + "].network contains a duplicate transport";
                                    }
                                }
                            }
                        }
                        for (String field : new String[] {"source", "user", "ip"}) {
                            Object valuesValue = rule.get(field);
                            if (valuesValue instanceof List) {
                                List<?> values = (List<?>) valuesValue;
                                for (int valueIndex = 0; valueIndex < values.size(); valueIndex++) {
                                    String token = (String) values.get(valueIndex);
                                    if ("ip".equals(field)) {
                                        if (!isValidIpCidr(token)) {
                                            return "Xray routing.rules[" + i + "].ip["
                                                    + valueIndex + "] must be a valid IPv4 or IPv6 address/CIDR";
                                        }
                                    } else if (token.indexOf('/') >= 0) {
                                        return "Xray routing.rules[" + i + "]." + field
                                                + "[" + valueIndex + "] must not contain a CIDR prefix";
                                    }
                                }
                            }
                        }
                        for (String field : new String[] {"port", "sourcePort"}) {
                            Object rangeValue = rule.get(field);
                            if (rangeValue instanceof String) {
                                String range = (String) rangeValue;
                                if (!isValidPortExpression(range)) {
                                    return "Xray routing.rules[" + i + "]." + field
                                            + " must contain valid port numbers or ranges";
                                }
                            }
                        }
                        for (String field : new String[] {"type", "outboundTag", "balancerTag",
                                "network", "port", "sourcePort", "attrs"}) {
                            if (rule.containsKey(field) && !(rule.get(field) instanceof String)) {
                                return "Xray routing.rules[" + i + "]." + field + " must be a string";
                            }
                        }
                        if (rule.containsKey("network")
                                && !isValidRoutingNetwork((String) rule.get("network"))) {
                            return "Xray routing.rules[" + i
                                    + "].network must be a comma-separated list of tcp and/or udp";
                        }
                        if (rule.containsKey("outboundTag") && rule.containsKey("balancerTag")) {
                            return "Xray routing.rules[" + i
                                    + "] must select either outboundTag or balancerTag, not both";
                        }
                        for (String target : new String[] {"outboundTag", "balancerTag"}) {
                            Object targetValue = rule.get(target);
                            if (targetValue instanceof String && ((String) targetValue).trim().isEmpty()) {
                                return "Xray routing.rules[" + i + "]." + target
                                        + " must not be empty";
                            }
                        }
                        Object outboundTarget = rule.get("outboundTag");
                        if (outboundTarget instanceof String && root.get("outbounds") instanceof List) {
                            boolean foundOutbound = false;
                            for (Object outboundValue : (List<?>) root.get("outbounds")) {
                                if (!(outboundValue instanceof Map)) continue;
                                Object outboundTag = ((Map<?, ?>) outboundValue).get("tag");
                                if (outboundTarget.equals(outboundTag)) {
                                    foundOutbound = true;
                                    break;
                                }
                            }
                            if (!foundOutbound) {
                                return "Xray routing.rules[" + i
                                        + "].outboundTag does not match a declared outbound tag";
                            }
                        }
                        if (rule.containsKey("ruleTag")
                                && (!(rule.get("ruleTag") instanceof String)
                                    || ((String) rule.get("ruleTag")).trim().isEmpty())) {
                            return "Xray routing.rules[" + i
                                    + "].ruleTag must be a non-empty string";
                        }
                        Object selectedBalancer = rule.get("balancerTag");
                        if (rule.containsKey("balancerTag")
                                && (!(selectedBalancer instanceof String)
                                    || ((String) selectedBalancer).trim().isEmpty())) {
                            return "Xray routing.rules[" + i
                                    + "].balancerTag must be a non-empty string";
                        }
                        if (selectedBalancer instanceof String
                                && !balancerTags.contains((String) selectedBalancer)) {
                            return "Xray routing.rules[" + i
                                    + "].balancerTag does not match a declared balancer tag";
                        }
                        Object ruleType = rule.get("type");
                        if (rule.containsKey("type")
                                && (!(ruleType instanceof String)
                                    || ((String) ruleType).trim().isEmpty())) {
                            return "Xray routing.rules[" + i + "].type must be a non-empty string";
                        }
                        Object domainValues = rule.get("domain");
                        if (domainValues instanceof List) {
                            List<?> domains = (List<?>) domainValues;
                            for (int domain = 0; domain < domains.size(); domain++) {
                                String domainValue = (String) domains.get(domain);
                                if (domainValue.trim().isEmpty()) {
                                    return "Xray routing.rules[" + i + "].domain[" + domain
                                            + "] must not be empty";
                                }
                            }
                        }
                    }
                }
            } else if ("policy".equals(section)) {
                Map<?, ?> policy = (Map<?, ?>) value;
                for (String field : new String[] {"levels", "system"}) {
                    if (policy.containsKey(field) && !(policy.get(field) instanceof Map)) {
                        return "Xray policy." + field + " must be an object";
                    }
                }
                if (policy.get("levels") instanceof Map) {
                    for (Map.Entry<?, ?> level : ((Map<?, ?>) policy.get("levels")).entrySet()) {
                        if (!(level.getKey() instanceof String) || !(level.getValue() instanceof Map)) {
                            return "Xray policy.levels entries must map level names to objects";
                        }
                        try {
                            if (Integer.parseInt((String) level.getKey()) < 0) {
                                return "Xray policy.levels keys must be non-negative integer strings";
                            }
                        } catch (NumberFormatException invalidLevel) {
                            return "Xray policy.levels keys must be non-negative integer strings";
                        }
                        Map<?, ?> limits = (Map<?, ?>) level.getValue();
                        for (String field : new String[] {"handshake", "connIdle", "uplinkOnly",
                                "downlinkOnly"}) {
                            if (limits.containsKey(field)
                                    && !isIntegerInRange(limits.get(field), 0L, Integer.MAX_VALUE)) {
                                return "Xray policy.levels." + level.getKey() + "." + field
                                        + " must be a non-negative integer";
                            }
                        }
                        for (String field : new String[] {"statsUserUplink", "statsUserDownlink"}) {
                            if (limits.containsKey(field) && !(limits.get(field) instanceof Boolean)) {
                                return "Xray policy.levels." + level.getKey() + "." + field
                                        + " must be a boolean";
                            }
                        }
                    }
                }
                if (policy.get("system") instanceof Map) {
                    Map<?, ?> system = (Map<?, ?>) policy.get("system");
                    for (String field : new String[] {"statsInboundUplink", "statsInboundDownlink",
                            "statsOutboundUplink", "statsOutboundDownlink"}) {
                        if (system.containsKey(field) && !(system.get(field) instanceof Boolean)) {
                            return "Xray policy.system." + field + " must be a boolean";
                        }
                    }
                }
            } else if ("stats".equals(section)) {
                Map<?, ?> stats = (Map<?, ?>) value;
                if (!stats.isEmpty()) return "Xray stats must be an empty object";
            } else if ("observatory".equals(section)) {
                Map<?, ?> observatory = (Map<?, ?>) value;
                if (observatory.containsKey("subjectSelector")
                        && !isStringList(observatory.get("subjectSelector"))) {
                    return "Xray observatory.subjectSelector must be an array of strings";
                }
                if (observatory.get("subjectSelector") instanceof List) {
                    List<?> selectors = (List<?>) observatory.get("subjectSelector");
                    for (int i = 0; i < selectors.size(); i++) {
                        if (((String) selectors.get(i)).trim().isEmpty()) {
                            return "Xray observatory.subjectSelector[" + i + "] must not be empty";
                        }
                    }
                }
                for (String field : new String[] {"probeURL", "probeInterval"}) {
                    if (observatory.containsKey(field)
                            && (!(observatory.get(field) instanceof String)
                                || ((String) observatory.get(field)).trim().isEmpty())) {
                        return "Xray observatory." + field + " must be a non-empty string";
                    }
                }
                if (observatory.containsKey("enableConcurrency")
                        && !(observatory.get("enableConcurrency") instanceof Boolean)) {
                    return "Xray observatory.enableConcurrency must be a boolean";
                }
            } else if ("log".equals(section)) {
                Map<?, ?> log = (Map<?, ?>) value;
                for (String field : new String[] {"access", "error", "loglevel"}) {
                    if (log.containsKey(field)
                            && (!(log.get(field) instanceof String)
                                || ((String) log.get(field)).trim().isEmpty())) {
                        return "Xray log." + field + " must be a non-empty string";
                    }
                }
                if (log.containsKey("loglevel")) {
                    Object level = log.get("loglevel");
                    if (!("debug".equals(level) || "info".equals(level) || "warning".equals(level)
                            || "error".equals(level) || "none".equals(level))) {
                        return "Xray log.loglevel must be debug, info, warning, error, or none";
                    }
                }
                if (log.containsKey("dnsLog") && !(log.get("dnsLog") instanceof Boolean)) {
                    return "Xray log.dnsLog must be a boolean";
                }
            } else if ("api".equals(section)) {
                Map<?, ?> api = (Map<?, ?>) value;
                if (api.containsKey("tag")
                        && (!(api.get("tag") instanceof String)
                            || ((String) api.get("tag")).trim().isEmpty())) {
                    return "Xray api.tag must be a non-empty string";
                }
                if (api.containsKey("services")) {
                    if (!isStringList(api.get("services"))) {
                        return "Xray api.services must be an array of strings";
                    }
                    List<?> services = (List<?>) api.get("services");
                    for (int service = 0; service < services.size(); service++) {
                        if (((String) services.get(service)).trim().isEmpty()) {
                            return "Xray api.services[" + service + "] must not be empty";
                        }
                    }
                }
            }
            if ("dns".equals(section)) {
                Map<?, ?> dns = (Map<?, ?>) value;
                for (String field : new String[] {"clientIp", "queryStrategy", "tag"}) {
                    if (dns.containsKey(field)
                            && (!(dns.get(field) instanceof String)
                                || ((String) dns.get(field)).trim().isEmpty())) {
                        return "Xray dns." + field + " must be a non-empty string";
                    }
                }
                if (dns.containsKey("queryStrategy")) {
                    String strategy = (String) dns.get("queryStrategy");
                    if (!("UseIP".equals(strategy) || "UseIPv4".equals(strategy)
                            || "UseIPv6".equals(strategy) || "UseIPv4v6".equals(strategy))) {
                        return "Xray dns.queryStrategy must be UseIP, UseIPv4, UseIPv6, or UseIPv4v6";
                    }
                }
                for (String field : new String[] {"disableCache", "disableFallback",
                        "disableFallbackIfMatch"}) {
                    if (dns.containsKey(field) && !(dns.get(field) instanceof Boolean)) {
                        return "Xray dns." + field + " must be a boolean";
                    }
                }
                if (dns.containsKey("hosts")) {
                    Object hostsValue = dns.get("hosts");
                    if (!(hostsValue instanceof Map)) {
                        return "Xray dns.hosts must be an object";
                    }
                    for (Map.Entry<?, ?> hostEntry : ((Map<?, ?>) hostsValue).entrySet()) {
                        if (!(hostEntry.getKey() instanceof String)
                                || ((String) hostEntry.getKey()).trim().isEmpty()) {
                            return "Xray dns.hosts keys must be non-empty domain strings";
                        }
                        Object hostAddresses = hostEntry.getValue();
                        if (!(hostAddresses instanceof String) && !isStringList(hostAddresses)) {
                            return "Xray dns.hosts[" + hostEntry.getKey()
                                    + "] must be an address string or an array of strings";
                        }
                        if (hostAddresses instanceof String
                                && ((String) hostAddresses).trim().isEmpty()) {
                            return "Xray dns.hosts[" + hostEntry.getKey()
                                    + "] must not be empty";
                        }
                        if (hostAddresses instanceof List) {
                            List<?> addresses = (List<?>) hostAddresses;
                            if (addresses.isEmpty()) {
                                return "Xray dns.hosts[" + hostEntry.getKey()
                                        + "] must contain at least one address";
                            }
                            for (int addressIndex = 0; addressIndex < addresses.size(); addressIndex++) {
                                if (((String) addresses.get(addressIndex)).trim().isEmpty()) {
                                    return "Xray dns.hosts[" + hostEntry.getKey()
                                            + "][" + addressIndex + "] must not be empty";
                                }
                            }
                        }
                    }
                }
                Object servers = dns.get("servers");
                if (dns.containsKey("servers")) {
                    if (!(servers instanceof List)) return "Xray dns.servers must be an array";
                    List<?> entries = (List<?>) servers;
                    for (int i = 0; i < entries.size(); i++) {
                        if (!(entries.get(i) instanceof String) && !(entries.get(i) instanceof Map)) {
                            return "Xray dns.servers[" + i + "] must be a string or object";
                        }
                        if (entries.get(i) instanceof String
                                && ((String) entries.get(i)).trim().isEmpty()) {
                            return "Xray dns.servers[" + i + "] must not be empty";
                        }
                        if (entries.get(i) instanceof Map) {
                            Map<?, ?> server = (Map<?, ?>) entries.get(i);
                            Object serverAddress = server.get("address");
                            if (!(serverAddress instanceof String)
                                    || ((String) serverAddress).trim().isEmpty()) {
                                return "Xray dns.servers[" + i
                                        + "].address must be a non-empty string";
                            }
                            for (String field : new String[] {"address", "clientIp", "queryStrategy", "tag"}) {
                                if (server.containsKey(field) && !(server.get(field) instanceof String)) {
                                    return "Xray dns.servers[" + i + "]." + field + " must be a string";
                                }
                                if (server.containsKey(field)
                                        && ((String) server.get(field)).trim().isEmpty()) {
                                    return "Xray dns.servers[" + i + "]." + field
                                            + " must not be empty";
                                }
                            }
                            if (server.containsKey("port")
                                    && !isIntegerInRange(server.get("port"), 1L, 65535L)) {
                                return "Xray dns.servers[" + i
                                        + "].port must be an integer from 1 to 65535";
                            }
                            if (server.containsKey("skipFallback")
                                    && !(server.get("skipFallback") instanceof Boolean)) {
                                return "Xray dns.servers[" + i + "].skipFallback must be a boolean";
                            }
                            if (server.containsKey("queryStrategy")) {
                                Object strategy = server.get("queryStrategy");
                                if (!("UseIP".equals(strategy) || "UseIPv4".equals(strategy)
                                        || "UseIPv6".equals(strategy) || "UseIPv4v6".equals(strategy))) {
                                    return "Xray dns.servers[" + i
                                            + "].queryStrategy must be UseIP, UseIPv4, UseIPv6, or UseIPv4v6";
                                }
                            }
                            for (String selectorField : new String[] {"domains", "expectIPs"}) {
                                if (server.containsKey(selectorField)
                                        && !isStringList(server.get(selectorField))) {
                                    return "Xray dns.servers[" + i + "]." + selectorField
                                            + " must be an array of strings";
                                }
                                if (server.get(selectorField) instanceof List) {
                                    List<?> selectors = (List<?>) server.get(selectorField);
                                    for (int selector = 0; selector < selectors.size(); selector++) {
                                        if (((String) selectors.get(selector)).trim().isEmpty()) {
                                            return "Xray dns.servers[" + i + "]." + selectorField
                                                    + "[" + selector + "] must not be empty";
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (dns.containsKey("clientIp")
                        && (!(dns.get("clientIp") instanceof String)
                            || ((String) dns.get("clientIp")).trim().isEmpty())) {
                    return "Xray dns.clientIp must be a non-empty string";
                }
                if (dns.containsKey("queryStrategy")) {
                    Object strategy = dns.get("queryStrategy");
                    if (!(strategy instanceof String)
                            || !("UseIP".equals(strategy) || "UseIPv4".equals(strategy)
                                || "UseIPv6".equals(strategy) || "UseIPv4v6".equals(strategy))) {
                        return "Xray dns.queryStrategy must be UseIP, UseIPv4, UseIPv6 or UseIPv4v6";
                    }
                }
                for (String flag : new String[] {"disableCache", "disableFallback",
                        "disableFallbackIfMatch"}) {
                    if (dns.containsKey(flag) && !(dns.get(flag) instanceof Boolean)) {
                        return "Xray dns." + flag + " must be a boolean";
                    }
                }
                Object hosts = dns.get("hosts");
                if (dns.containsKey("hosts")) {
                    if (!(hosts instanceof Map)) return "Xray dns.hosts must be an object";
                    for (Map.Entry<?, ?> host : ((Map<?, ?>) hosts).entrySet()) {
                        if (!(host.getKey() instanceof String)
                                || ((String) host.getKey()).trim().isEmpty()) {
                            return "Xray dns.hosts keys must be non-empty strings";
                        }
                        Object addresses = host.getValue();
                        if (!(addresses instanceof String) && !isStringList(addresses)) {
                            return "Xray dns.hosts." + host.getKey()
                                    + " must be a string or an array of strings";
                        }
                        if (addresses instanceof String
                                && ((String) addresses).trim().isEmpty()) {
                            return "Xray dns.hosts." + host.getKey() + " must not be empty";
                        }
                        if (addresses instanceof List) {
                            List<?> values = (List<?>) addresses;
                            for (int address = 0; address < values.size(); address++) {
                                if (((String) values.get(address)).trim().isEmpty()) {
                                    return "Xray dns.hosts." + host.getKey() + "[" + address
                                            + "] must not be empty";
                                }
                            }
                        }
                    }
                }
            }
        }
        return "";
    }

    private static String validateEntryOptions(Map<?, ?> entry, String section, int index) {
        String prefix = "Xray " + section + "[" + index + "].";
        for (String objectField : new String[] {"sniffing", "allocate", "proxySettings", "mux"}) {
            if (entry.containsKey(objectField) && !(entry.get(objectField) instanceof Map)) {
                return prefix + objectField + " must be an object";
            }
        }
        Object sniffingValue = entry.get("sniffing");
        if (sniffingValue instanceof Map) {
            Map<?, ?> sniffing = (Map<?, ?>) sniffingValue;
            for (String field : new String[] {"enabled", "metadataOnly", "routeOnly"}) {
                if (sniffing.containsKey(field) && !(sniffing.get(field) instanceof Boolean)) {
                    return prefix + "sniffing." + field + " must be a boolean";
                }
            }
            if (sniffing.containsKey("destOverride")) {
                if (!isStringList(sniffing.get("destOverride"))) {
                    return prefix + "sniffing.destOverride must be an array of strings";
                }
                List<?> overrides = (List<?>) sniffing.get("destOverride");
                for (int item = 0; item < overrides.size(); item++) {
                    if (((String) overrides.get(item)).trim().isEmpty()) {
                        return prefix + "sniffing.destOverride[" + item + "] must not be empty";
                    }
                }
            }
        }
        Object allocateValue = entry.get("allocate");
        if (allocateValue instanceof Map) {
            Map<?, ?> allocate = (Map<?, ?>) allocateValue;
            if (allocate.containsKey("strategy")
                    && (!(allocate.get("strategy") instanceof String)
                        || ((String) allocate.get("strategy")).trim().isEmpty())) {
                return prefix + "allocate.strategy must be a non-empty string";
            }
            for (String field : new String[] {"refresh", "concurrency"}) {
                Object value = allocate.get(field);
                if (allocate.containsKey(field) && !(value instanceof Number)) {
                    return prefix + "allocate." + field + " must be a number";
                }
            }
        }
        if (allocateValue instanceof Map) {
            Map<?, ?> allocate = (Map<?, ?>) allocateValue;
            for (String field : new String[] {"refresh", "concurrency"}) {
                if (allocate.containsKey(field)
                        && !isIntegerInRange(allocate.get(field), 0L, Integer.MAX_VALUE)) {
                    return prefix + "allocate." + field
                            + " must be a non-negative 32-bit integer";
                }
            }
        }
        Object proxyValue = entry.get("proxySettings");
        if (proxyValue instanceof Map) {
            Map<?, ?> proxy = (Map<?, ?>) proxyValue;
            if (proxy.containsKey("tag")
                    && (!(proxy.get("tag") instanceof String)
                        || ((String) proxy.get("tag")).trim().isEmpty())) {
                return prefix + "proxySettings.tag must be a non-empty string";
            }
            if (proxy.containsKey("transportLayer")
                    && !(proxy.get("transportLayer") instanceof Boolean)) {
                return prefix + "proxySettings.transportLayer must be a boolean";
            }
            if (proxy.containsKey("userLevel") && !(proxy.get("userLevel") instanceof Number)) {
                return prefix + "proxySettings.userLevel must be a number";
            }
        }
        if (proxyValue instanceof Map) {
            Map<?, ?> proxy = (Map<?, ?>) proxyValue;
            if (proxy.containsKey("userLevel")
                    && !isIntegerInRange(proxy.get("userLevel"), 0L, 4294967295L)) {
                return prefix + "proxySettings.userLevel must be an integer from 0 to 4294967295";
            }
        }
        Object muxValue = entry.get("mux");
        if (muxValue instanceof Map) {
            Map<?, ?> mux = (Map<?, ?>) muxValue;
            if (mux.containsKey("enabled") && !(mux.get("enabled") instanceof Boolean)) {
                return prefix + "mux.enabled must be a boolean";
            }
            for (String field : new String[] {"concurrency", "xudpConcurrency"}) {
                Object value = mux.get(field);
                if (mux.containsKey(field) && !(value instanceof Number)) {
                    return prefix + "mux." + field + " must be a number";
                }
            }
            for (String field : new String[] {"concurrency", "xudpConcurrency"}) {
                if (mux.containsKey(field)
                        && !isIntegerInRange(mux.get(field), Integer.MIN_VALUE, Integer.MAX_VALUE)) {
                    return prefix + "mux." + field + " must be a signed 32-bit integer";
                }
            }
            if (mux.containsKey("xudpProxyUDP443")
                    && !(mux.get("xudpProxyUDP443") instanceof String)) {
                return prefix + "mux.xudpProxyUDP443 must be a string";
            }
        }
        return null;
    }

    private static boolean isTlsVersion(String version) {
        return "1.0".equals(version) || "1.1".equals(version)
                || "1.2".equals(version) || "1.3".equals(version);
    }

    private static int compareTlsVersions(String left, String right) {
        return Integer.compare(Integer.parseInt(left.substring(2)),
                Integer.parseInt(right.substring(2)));
    }

    private static boolean isRealityShortId(Object value) {
        if (!(value instanceof String)) return false;
        String shortId = (String) value;
        if (shortId.length() > 16 || (shortId.length() & 1) != 0) return false;
        for (int i = 0; i < shortId.length(); i++) {
            if (Character.digit(shortId.charAt(i), 16) < 0) return false;
        }
        return true;
    }

    private static boolean isRealitySpiderPath(Object value) {
        if (!(value instanceof String)) return false;
        String path = (String) value;
        if (path.isEmpty()) return true;
        if (path.charAt(0) != '/') return false;
        for (int i = 0; i < path.length(); i++) {
            char ch = path.charAt(i);
            if (ch <= 0x1f || ch == 0x7f) return false;
        }
        return true;
    }

    private static int[] parseRealityVersion(Object value) {
        if (!(value instanceof String)) return null;
        String version = (String) value;
        String[] parts = version.split("\\.", -1);
        if (parts.length != 3) return null;
        int[] parsed = new int[3];
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].isEmpty()) return null;
            long component = 0L;
            for (int j = 0; j < parts[i].length(); j++) {
                char digit = parts[i].charAt(j);
                if (digit < '0' || digit > '9') return null;
                final int numericDigit = digit - '0';
                // Check before multiplying: an arbitrarily long JSON string can overflow
                // long and wrap back into the accepted range if validation happens after.
                if (component > (Integer.MAX_VALUE - numericDigit) / 10L) return null;
                component = component * 10L + numericDigit;
            }
            parsed[i] = (int) component;
        }
        return parsed;
    }

    private static int compareRealityVersions(int[] left, int[] right) {
        for (int i = 0; i < 3; i++) {
            int compared = Integer.compare(left[i], right[i]);
            if (compared != 0) return compared;
        }
        return 0;
    }

    private static String validateStreamOption(Map<?, ?> option, String section,
                                               int entry, String name) {
        String prefix = "Xray " + section + "[" + entry + "].streamSettings." + name + ".";
        String[] stringFields = new String[0];
        String[] listFields = new String[0];
        String[] booleanFields = new String[0];
        String[] numberFields = new String[0];
        if ("tlsSettings".equals(name)) {
            stringFields = new String[] {"serverName", "minVersion", "maxVersion", "cipherSuites", "echConfigList"};
            listFields = new String[] {"alpn", "pinnedPeerCertSha256"};
            booleanFields = new String[] {"allowInsecure", "rejectUnknownSni", "enableSessionResumption",
                    "disableSystemRoot", "echForceQuery"};
        } else if ("realitySettings".equals(name)) {
            // Reality has distinct client and server schemas: clients use publicKey/shortId,
            // while servers use privateKey/shortIds and a destination.
            stringFields = new String[] {"serverName", "fingerprint", "publicKey", "privateKey",
                    "shortId", "spiderX", "dest", "minClientVer", "maxClientVer"};
            listFields = new String[] {"serverNames", "shortIds"};
            booleanFields = new String[] {"show"};
            numberFields = new String[] {"xver", "maxTimeDiff"};
        } else if ("wsSettings".equals(name) || "httpupgradeSettings".equals(name)) {
            stringFields = new String[] {"path", "host"};
        } else if ("grpcSettings".equals(name)) {
            stringFields = new String[] {"serviceName", "authority", "userAgent"};
            booleanFields = new String[] {"multiMode"};
            numberFields = new String[] {"idle_timeout", "health_check_timeout"};
        } else if ("sockopt".equals(name)) {
            // Xray's sockopt.tproxy selects a string-valued transparent-proxy mode
            // (for example "redirect" or "tproxy"); treating it as a boolean rejects
            // valid routing configurations before they can reach the native core.
            stringFields = new String[] {"interface", "tcpCongestion", "domainStrategy",
                    "dialerProxy", "tproxy"};
            booleanFields = new String[] {"tcpFastOpen", "tcpMptcp"};
            numberFields = new String[] {"mark", "tcpKeepAliveInterval", "tcpKeepAliveIdle",
                    "tcpUserTimeout", "tcpWindowClamp"};
        } else if ("splithttpSettings".equals(name) || "xhttpSettings".equals(name)) {
            stringFields = new String[] {"path", "host", "mode"};
            booleanFields = new String[] {"noSSEHeader", "noGRPCHeader"};
        } else if ("httpSettings".equals(name)) {
            stringFields = new String[] {"path"};
            listFields = new String[] {"host"};
        } else if ("kcpSettings".equals(name)) {
            stringFields = new String[] {"seed"};
            numberFields = new String[] {"mtu", "tti", "uplinkCapacity", "downlinkCapacity",
                    "congestion", "readBufferSize", "writeBufferSize"};
        } else if ("quicSettings".equals(name)) {
            stringFields = new String[] {"security", "key"};
        } else if ("tcpSettings".equals(name)) {
            // TCP header structure is validated below; retain forward-compatible extension fields.
        } else if ("dsSettings".equals(name)) {
            stringFields = new String[] {"path", "host"};
        }
        for (String field : stringFields) {
            if (option.containsKey(field) && !(option.get(field) instanceof String)) {
                return prefix + field + " must be a string";
            }
        }
        String[] requiredTextFields = new String[0];
        if ("tlsSettings".equals(name)) {
            requiredTextFields = new String[] {"serverName"};
        } else if ("realitySettings".equals(name)) {
            if ("inbounds".equals(section)) {
                requiredTextFields = new String[] {"dest", "privateKey"};
            } else {
                requiredTextFields = new String[] {"serverName", "fingerprint", "publicKey"};
            }
        } else if ("wsSettings".equals(name) || "httpupgradeSettings".equals(name)
                || "splithttpSettings".equals(name) || "xhttpSettings".equals(name)
                || "dsSettings".equals(name)) {
            requiredTextFields = new String[] {"path"};
        } else if ("grpcSettings".equals(name)) {
            requiredTextFields = new String[] {"serviceName"};
        } else if ("tcpSettings".equals(name)) {
            // Header fields are validated in their own nested structure.
        }
        for (String field : requiredTextFields) {
            Object value = option.get(field);
            if (option.containsKey(field) && (!(value instanceof String)
                    || ((String) value).trim().isEmpty())) {
                return prefix + field + " must be a non-empty string";
            }
        }
        if ("tlsSettings".equals(name)) {
            Object pinsValue = option.get("pinnedPeerCertSha256");
            if (pinsValue instanceof List) {
                Set<String> seenPins = new java.util.HashSet<>();
                List<?> pins = (List<?>) pinsValue;
                for (int item = 0; item < pins.size(); item++) {
                    Object rawPin = pins.get(item);
                    if (!(rawPin instanceof String)) {
                        return prefix + "pinnedPeerCertSha256[" + item + "] must be a string";
                    }
                    String identity = sha256PinIdentity(((String) rawPin).trim());
                    if (identity == null) {
                        return prefix + "pinnedPeerCertSha256[" + item
                                + "] must be a SHA-256 pin in hexadecimal or base64 form";
                    }
                    if (!seenPins.add(identity)) {
                        return prefix + "pinnedPeerCertSha256 contains duplicate value at index " + item;
                    }
                }
            }
            Object alpnValue = option.get("alpn");
            if (alpnValue instanceof List) {
                Set<String> seenAlpn = new java.util.HashSet<>();
                List<?> protocols = (List<?>) alpnValue;
                for (int item = 0; item < protocols.size(); item++) {
                    Object rawProtocol = protocols.get(item);
                    if (!(rawProtocol instanceof String)) {
                        return prefix + "alpn[" + item + "] must be a string";
                    }
                    String protocol = ((String) rawProtocol).trim();
                    if (!isValidAlpnToken(protocol)) {
                        return prefix + "alpn[" + item + "] must be a valid ALPN protocol token";
                    }
                    if (!seenAlpn.add(protocol)) {
                        return prefix + "alpn contains duplicate value at index " + item;
                    }
                }
            }
            String minVersion = (String) option.get("minVersion");
            String maxVersion = (String) option.get("maxVersion");
            if (option.containsKey("minVersion") && !isTlsVersion(minVersion)) {
                return prefix + "minVersion must be 1.0, 1.1, 1.2, or 1.3";
            }
            if (option.containsKey("maxVersion") && !isTlsVersion(maxVersion)) {
                return prefix + "maxVersion must be 1.0, 1.1, 1.2, or 1.3";
            }
            if (isTlsVersion(minVersion) && isTlsVersion(maxVersion)
                    && compareTlsVersions(minVersion, maxVersion) > 0) {
                return prefix + "minVersion must not exceed maxVersion";
            }
        }
        for (String field : listFields) {
            if (option.containsKey(field) && !isStringList(option.get(field))) {
                return prefix + field + " must be an array of strings";
            }
            if (option.get(field) instanceof List) {
                List<?> values = (List<?>) option.get(field);
                for (int item = 0; item < values.size(); item++) {
                    if (((String) values.get(item)).trim().isEmpty()) {
                        return prefix + field + "[" + item + "] must not be empty";
                    }
                }
            }
        }
        if ("realitySettings".equals(name)) {
            if (option.containsKey("xver")
                    && !isIntegerInRange(option.get("xver"), 0L, 2L)) {
                return prefix + "xver must be an integer from 0 to 2";
            }
            if (option.containsKey("maxTimeDiff")
                    && !isIntegerInRange(option.get("maxTimeDiff"), 0L, Long.MAX_VALUE)) {
                return prefix + "maxTimeDiff must be a non-negative integer";
            }
        }
        if ("realitySettings".equals(name)) {
            Object serverNamesValue = option.get("serverNames");
            if (serverNamesValue instanceof List) {
                Set<String> seenNames = new java.util.HashSet<>();
                List<?> serverNames = (List<?>) serverNamesValue;
                for (int item = 0; item < serverNames.size(); item++) {
                    String serverName = ((String) serverNames.get(item)).trim()
                            .toLowerCase(Locale.ROOT);
                    if (!seenNames.add(serverName)) {
                        return prefix + "serverNames contains duplicate value at index " + item;
                    }
                }
            }
            Object shortIdsValue = option.get("shortIds");
            if (shortIdsValue instanceof List) {
                Set<String> seenIds = new java.util.HashSet<>();
                List<?> shortIds = (List<?>) shortIdsValue;
                for (int item = 0; item < shortIds.size(); item++) {
                    String shortId = (String) shortIds.get(item);
                    if (!isRealityShortId(shortId)) {
                        return prefix + "shortIds[" + item + "] must be an even-length hexadecimal value of at most 16 characters";
                    }
                    if (!seenIds.add(shortId.toLowerCase(Locale.ROOT))) {
                        return prefix + "shortIds contains duplicate value at index " + item;
                    }
                }
            }
        }
        if ("realitySettings".equals(name)) {
            if (option.containsKey("spiderX")
                    && !isRealitySpiderPath(option.get("spiderX"))) {
                return prefix + "spiderX must be an absolute path without control characters";
            }
        }
        if ("realitySettings".equals(name)) {
            int[] minimumClient = null;
            int[] maximumClient = null;
            if (option.containsKey("minClientVer")) {
                minimumClient = parseRealityVersion(option.get("minClientVer"));
                if (minimumClient == null) {
                    return prefix + "minClientVer must be a three-part numeric version";
                }
            }
            if (option.containsKey("maxClientVer")) {
                maximumClient = parseRealityVersion(option.get("maxClientVer"));
                if (maximumClient == null) {
                    return prefix + "maxClientVer must be a three-part numeric version";
                }
            }
            if (minimumClient != null && maximumClient != null
                    && compareRealityVersions(minimumClient, maximumClient) > 0) {
                return prefix + "minClientVer must not exceed maxClientVer";
            }
        }
        if ("realitySettings".equals(name)) {
            // REALITY short IDs are hexadecimal byte strings of at most eight bytes.
            // Empty is valid (the protocol's zero short-ID); odd-length and non-hex
            // values are rejected before they cross the native/JNI boundary.
            if (option.containsKey("shortId")
                    && !isRealityShortId(option.get("shortId"))) {
                return prefix + "shortId must be an even-length hexadecimal string of at most 16 characters";
            }
            if (option.get("shortIds") instanceof List) {
                List<?> shortIds = (List<?>) option.get("shortIds");
                for (int item = 0; item < shortIds.size(); item++) {
                    if (!isRealityShortId(shortIds.get(item))) {
                        return prefix + "shortIds[" + item
                                + "] must be an even-length hexadecimal string of at most 16 characters";
                    }
                }
            }
        }

        for (String field : booleanFields) {
            if (option.containsKey(field) && !(option.get(field) instanceof Boolean)) {
                return prefix + field + " must be a boolean";
            }
        }
        for (String field : numberFields) {
            if (option.containsKey(field) && !(option.get(field) instanceof Number)) {
                return prefix + field + " must be a number";
            }
        }

        if ("grpcSettings".equals(name) || "kcpSettings".equals(name)) {
            // These transport options are consumed as Go integer fields. Reject
            // fractions and out-of-range values before crossing the JSON/JNI boundary.
            for (String field : numberFields) {
                if (option.containsKey(field)
                        && !isIntegerInRange(option.get(field), 0L, Integer.MAX_VALUE)) {
                    return prefix + field + " must be a non-negative 32-bit integer";
                }
            }
        }

        if ("sockopt".equals(name)) {
            // Linux SO_MARK is an unsigned 32-bit value. The generic JSON-number
            // check above is not sufficient: JNI/native conversion must not receive
            // fractional or out-of-range values.
            if (option.containsKey("mark")
                    && !isIntegerInRange(option.get("mark"), 0L, 4294967295L)) {
                return prefix + "mark must be an integer from 0 to 4294967295";
            }
            for (String field : new String[] {"tcpKeepAliveInterval", "tcpKeepAliveIdle",
                    "tcpUserTimeout", "tcpWindowClamp"}) {
                if (option.containsKey(field)
                        && !isIntegerInRange(option.get(field), 0L, Integer.MAX_VALUE)) {
                    return prefix + field + " must be a non-negative 32-bit integer";
                }
            }
        }

        if ("tlsSettings".equals(name) && option.containsKey("certificates")) {
            Object certificatesValue = option.get("certificates");
            if (!(certificatesValue instanceof List)) {
                return prefix + "certificates must be an array";
            }
            List<?> certificates = (List<?>) certificatesValue;
            for (int i = 0; i < certificates.size(); i++) {
                Object certificateValue = certificates.get(i);
                if (!(certificateValue instanceof Map)) {
                    return prefix + "certificates[" + i + "] must be an object";
                }
                Map<?, ?> certificate = (Map<?, ?>) certificateValue;
                for (String field : new String[] {"usage", "key", "certificateFile", "keyFile"}) {
                    if (certificate.containsKey(field) && !(certificate.get(field) instanceof String)) {
                        return prefix + "certificates[" + i + "]." + field + " must be a string";
                    }
                }
                for (String field : new String[] {"usage", "key", "certificateFile", "keyFile"}) {
                    Object value = certificate.get(field);
                    if (certificate.containsKey(field)
                            && (!(value instanceof String) || ((String) value).trim().isEmpty())) {
                        return prefix + "certificates[" + i + "]." + field
                                + " must be a non-empty string";
                    }
                }
                if (certificate.containsKey("certificate")
                        && !isStringList(certificate.get("certificate"))) {
                    return prefix + "certificates[" + i + "].certificate must be an array of strings";
                }
                if (certificate.get("certificate") instanceof List) {
                    List<?> chain = (List<?>) certificate.get("certificate");
                    for (int item = 0; item < chain.size(); item++) {
                        if (((String) chain.get(item)).trim().isEmpty()) {
                            return prefix + "certificates[" + i + "].certificate[" + item
                                    + "] must not be empty";
                        }
                    }
                }
                boolean inlineCertificate = certificate.containsKey("certificate")
                        && certificate.get("certificate") instanceof List
                        && !((List<?>) certificate.get("certificate")).isEmpty();
                boolean fileCertificate = certificate.containsKey("certificateFile");
                boolean inlineKey = certificate.containsKey("key");
                boolean fileKey = certificate.containsKey("keyFile");
                if ((inlineCertificate || fileCertificate) && !(inlineKey || fileKey)) {
                    return prefix + "certificates[" + i
                            + "] must provide key or keyFile when a certificate is configured";
                }
                if ((inlineKey || fileKey) && !(inlineCertificate || fileCertificate)) {
                    return prefix + "certificates[" + i
                            + "] must provide certificate or certificateFile when a key is configured";
                }
                for (String field : new String[] {"oneTimeLoading", "buildChain"}) {
                    if (certificate.containsKey(field) && !(certificate.get(field) instanceof Boolean)) {
                        return prefix + "certificates[" + i + "]." + field + " must be a boolean";
                    }
                }
                if (certificate.containsKey("ocspStapling")
                        && !isIntegerInRange(certificate.get("ocspStapling"), 0L, Integer.MAX_VALUE)) {
                    return prefix + "certificates[" + i + "].ocspStapling must be a non-negative integer";
                }
            }
        }
        if ("realitySettings".equals(name)) {
            Object xver = option.get("xver");
            if (option.containsKey("xver") && !isIntegerInRange(xver, 0L, 255L)) {
                return prefix + "xver must be an integer from 0 to 255";
            }
            Object maxTimeDiff = option.get("maxTimeDiff");
            if (option.containsKey("maxTimeDiff") && !isNonNegativeNumber(maxTimeDiff)) {
                return prefix + "maxTimeDiff must be a non-negative number";
            }
        }
        for (String field : new String[] {"headers"}) {
            Object headers = option.get(field);
            if (option.containsKey(field)) {
                if (!(headers instanceof Map)) return prefix + field + " must be an object";
                for (Map.Entry<?, ?> header : ((Map<?, ?>) headers).entrySet()) {
                    if (!(header.getKey() instanceof String) || !(header.getValue() instanceof String)) {
                        return prefix + field + " must contain string names and values";
                    }
                }
            }
        }
        Object header = option.get("header");
        if (option.containsKey("header")) {
            if (!(header instanceof Map)) return prefix + "header must be an object";
            Map<?, ?> headerObject = (Map<?, ?>) header;
            if (headerObject.containsKey("type")) {
                Object headerType = headerObject.get("type");
                if (!(headerType instanceof String)
                        || ((String) headerType).trim().isEmpty()) {
                    return prefix + "header.type must be a non-empty string";
                }
            }
            if (headerObject.containsKey("type")) {
                String headerType = (String) headerObject.get("type");
                if (!("none".equals(headerType) || "http".equals(headerType))) {
                    return prefix + "header.type must be none or http";
                }
            }
            if ("none".equals(headerObject.get("type"))
                    && (headerObject.containsKey("request") || headerObject.containsKey("response"))) {
                return prefix + "header request/response must not be set when type is none";
            }
            for (String messageName : new String[] {"request", "response"}) {
                Object messageValue = headerObject.get(messageName);
                if (headerObject.containsKey(messageName) && !(messageValue instanceof Map)) {
                    return prefix + "header." + messageName + " must be an object";
                }
                if (messageValue instanceof Map) {
                    Map<?, ?> message = (Map<?, ?>) messageValue;
                    for (String field : new String[] {"version", "method", "status", "reason"}) {
                        if (message.containsKey(field) && !(message.get(field) instanceof String)) {
                            return prefix + "header." + messageName + "." + field + " must be a string";
                        }
                    }
                    if (message.containsKey("path") && !isStringList(message.get("path"))) {
                        return prefix + "header." + messageName + ".path must be an array of strings";
                    }
                    if (message.get("path") instanceof List) {
                        List<?> paths = (List<?>) message.get("path");
                        for (int item = 0; item < paths.size(); item++) {
                            if (((String) paths.get(item)).trim().isEmpty()) {
                                return prefix + "header." + messageName + ".path[" + item
                                        + "] must not be empty";
                            }
                        }
                    }
                    Object messageHeaders = message.get("headers");
                    if (message.containsKey("headers")) {
                        if (!(messageHeaders instanceof Map)) {
                            return prefix + "header." + messageName + ".headers must be an object";
                        }
                        for (Map.Entry<?, ?> item : ((Map<?, ?>) messageHeaders).entrySet()) {
                            if (!(item.getKey() instanceof String) || !(item.getValue() instanceof String)) {
                                return prefix + "header." + messageName
                                        + ".headers must contain string names and values";
                            }
                        }
                    }
                }
            }
        }
        Object extra = option.get("extra");
        if (option.containsKey("extra") && !(extra instanceof Map) && !(extra instanceof String)) {
            return prefix + "extra must be an object or string";
        }
        return null;
    }

    private static String validateEndpoint(Map<?, ?> endpoint, String section,
                                           int entry, String field, int item) {
        for (String name : new String[] {"address", "password", "method", "email",
                "publicKey", "preSharedKey", "endpoint"}) {
            if (endpoint.containsKey(name)
                    && (endpoint.get(name) == null || !(endpoint.get(name) instanceof String))) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "]." + name + " must be a string";
            }
        }
        for (String name : new String[] {"password", "method", "preSharedKey"}) {
            Object credential = endpoint.get(name);
            if (endpoint.containsKey(name)
                    && (!(credential instanceof String) || ((String) credential).trim().isEmpty())) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "]." + name + " must be a non-empty string";
            }
        }
        if (("vnext".equals(field) || "servers".equals(field))
                && (!(endpoint.get("address") instanceof String)
                    || ((String) endpoint.get("address")).trim().isEmpty())) {
            return "Xray " + section + "[" + entry + "].settings." + field
                    + "[" + item + "].address must be a non-empty string";
        }
        if ("peers".equals(field)) {
            Object peerEndpoint = endpoint.get("endpoint");
            if (peerEndpoint instanceof String
                    && !isValidHostPort((String) peerEndpoint)) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "].endpoint must be a host and port from 1 to 65535";
            }
            for (String required : new String[] {"publicKey", "endpoint"}) {
                Object requiredValue = endpoint.get(required);
                if (!(requiredValue instanceof String)
                        || ((String) requiredValue).trim().isEmpty()) {
                    return "Xray " + section + "[" + entry + "].settings." + field
                            + "[" + item + "]." + required + " must be a non-empty string";
                }
            }
        }
        Object address = endpoint.get("address");
        if (endpoint.containsKey("address")
                && (!(address instanceof String) || ((String) address).trim().isEmpty())) {
            return "Xray " + section + "[" + entry + "].settings." + field
                    + "[" + item + "].address must be a non-empty string";
        }
        if (address instanceof String && hasWhitespaceOrControl((String) address)) {
            return "Xray " + section + "[" + entry + "].settings." + field
                    + "[" + item + "].address must not contain whitespace or control characters";
        }
        for (String name : new String[] {"publicKey", "endpoint"}) {
            Object text = endpoint.get(name);
            if (endpoint.containsKey(name)
                    && (!(text instanceof String) || ((String) text).trim().isEmpty())) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "]." + name + " must be a non-empty string";
            }
        }
        if (endpoint.containsKey("allowedIPs")) {
            Object allowedIPs = endpoint.get("allowedIPs");
            if (!isStringList(allowedIPs)) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "].allowedIPs must be an array of strings";
            }
            List<?> ranges = (List<?>) allowedIPs;
            for (int range = 0; range < ranges.size(); range++) {
                String cidr = ((String) ranges.get(range)).trim();
                if (cidr.isEmpty()) {
                    return "Xray " + section + "[" + entry + "].settings." + field
                            + "[" + item + "].allowedIPs[" + range + "] must not be empty";
                }
                if (!isValidIpCidr(cidr)) {
                    return "Xray " + section + "[" + entry + "].settings." + field
                            + "[" + item + "].allowedIPs[" + range + "] must be a valid IPv4 or IPv6 CIDR";
                }
            }
        }
        Object port = endpoint.get("port");
        if (("vnext".equals(field) || "servers".equals(field))
                && !endpoint.containsKey("port")) {
            return "Xray " + section + "[" + entry + "].settings." + field
                    + "[" + item + "].port must be an integer from 1 to 65535";
        }
        if (endpoint.containsKey("port")) {
            if (!(port instanceof Number)) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "].port must be a number";
            }
            BigDecimal numericPort;
            try {
                numericPort = port instanceof KingJsonNumber
                        ? new BigDecimal(((KingJsonNumber) port).lexeme)
                        : new BigDecimal(port.toString());
            } catch (NumberFormatException invalidNumber) {
                numericPort = null;
            }
            if (numericPort == null || numericPort.stripTrailingZeros().scale() > 0
                    || numericPort.compareTo(BigDecimal.ONE) < 0
                    || numericPort.compareTo(BigDecimal.valueOf(65535L)) > 0) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "].port must be an integer from 1 to 65535";
            }
        }
        return null;
    }

    private static String validateUser(Map<?, ?> user, String section, int entry,
                                       String field, int item, int index) {
        for (String name : new String[] {"id", "email", "password", "flow",
                "encryption", "security", "alterId", "level", "user", "pass"}) {
            Object value = user.get(name);
            if (!user.containsKey(name)) continue;
            if (value == null) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "][" + index + "]." + name + " must not be null";
            }
            if ("level".equals(name) || "alterId".equals(name)) {
                BigDecimal numeric;
                try {
                    numeric = value instanceof KingJsonNumber
                            ? new BigDecimal(((KingJsonNumber) value).lexeme)
                            : value instanceof Number
                                    ? new BigDecimal(value.toString()) : null;
                } catch (NumberFormatException invalidNumber) {
                    numeric = null;
                }
                BigDecimal maximum = "alterId".equals(name)
                        ? BigDecimal.valueOf(65535L) : new BigDecimal("4294967295");
                if (numeric == null || numeric.stripTrailingZeros().scale() > 0
                        || numeric.signum() < 0 || numeric.compareTo(maximum) > 0) {
                    return "Xray " + section + "[" + entry + "].settings." + field
                            + "[" + item + "][" + index + "]." + name
                            + " must be a non-negative integer in range";
                }
            } else if (!(value instanceof String)) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "][" + index + "]." + name + " must be a string";
            }
            if (("id".equals(name) || "email".equals(name) || "password".equals(name)
                    || "user".equals(name) || "pass".equals(name))
                    && value instanceof String && ((String) value).trim().isEmpty()) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "][" + index + "]." + name + " must not be empty";
            }
            if (("id".equals(name) || "password".equals(name)
                    || "user".equals(name) || "pass".equals(name))
                    && value instanceof String && ((String) value).trim().isEmpty()) {
                return "Xray " + section + "[" + entry + "].settings." + field
                        + "[" + item + "][" + index + "]." + name + " must not be empty";
            }
        }
        return null;
    }

    private static String[] inboundArrayFields(String protocol) {
        switch (protocol) {
            case "vless":
            case "vmess":
            case "trojan":
            case "shadowsocks":
                return new String[] {"clients"};
            case "socks":
            case "http":
                return new String[] {"accounts"};
            default:
                return new String[0];
        }
    }

    private static String[] outboundArrayFields(String protocol) {
        switch (protocol) {
            case "vless":
            case "vmess":
                return new String[] {"vnext"};
            case "trojan":
            case "shadowsocks":
            case "socks":
            case "http":
                return new String[] {"servers"};
            case "wireguard":
                return new String[] {"peers"};
            default:
                return new String[0];
        }
    }

    private static String[] outboundObjectFields(String protocol) {
        switch (protocol) {
            case "blackhole":
                return new String[] {"response"};
            case "dns":
                return new String[0];
            default:
                return new String[0];
        }
    }

    /** Accepts DNS/IPv4 host:port and bracketed IPv6 [host]:port endpoints. */
    private static boolean isValidHostPort(String value) {
        if (value == null || value.isEmpty() || !value.equals(value.trim())) return false;
        final String host;
        final String portText;
        if (value.charAt(0) == '[') {
            int close = value.indexOf(']');
            if (close <= 1 || close + 1 >= value.length()
                    || value.charAt(close + 1) != ':') return false;
            host = value.substring(1, close);
            portText = value.substring(close + 2);
            if (!isValidIpv6Literal(host) || host.indexOf('%') >= 0) return false;
        } else {
            int colon = value.lastIndexOf(':');
            if (colon <= 0 || colon != value.indexOf(':')) return false;
            host = value.substring(0, colon);
            portText = value.substring(colon + 1);
        }
        if (host.isEmpty() || portText.isEmpty()) return false;
        // A dotted numeric host is an IPv4 literal, not a DNS name. Reject
        // out-of-range octets instead of allowing malformed addresses through.
        boolean numericDottedHost = host.indexOf('.') >= 0;
        for (int i = 0; numericDottedHost && i < host.length(); i++) {
            char ch = host.charAt(i);
            numericDottedHost = (ch >= '0' && ch <= '9') || ch == '.';
        }
        if (numericDottedHost && !isValidIpv4Literal(host)) return false;
        // DNS labels are validated without resolving them: this catches malformed
        // endpoint names early while retaining internationalized names (IDNA ASCII
        // form), service labels, and future transport hostnames.
        if (!numericDottedHost && host.indexOf(':') < 0 && !isValidDnsHost(host)) return false;
        // Endpoint hosts may contain no whitespace or control characters.
        for (int i = 0; i < host.length(); i++) {
            char ch = host.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) return false;
        }
        for (int i = 0; i < portText.length(); i++) {
            char digit = portText.charAt(i);
            if (digit < '0' || digit > '9') return false;
        }
        try {
            int port = Integer.parseInt(portText);
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException invalidPort) {
            return false;
        }
    }

    private static boolean isValidDnsHost(String host) {
        if (host == null || host.isEmpty() || host.length() > 253) return false;
        String candidate = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        if (candidate.isEmpty()) return false;
        String[] labels = candidate.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63
                    || label.charAt(0) == '-' || label.charAt(label.length() - 1) == '-') {
                return false;
            }
            for (int i = 0; i < label.length(); i++) {
                char ch = label.charAt(i);
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                        || (ch >= '0' && ch <= '9') || ch == '-')) return false;
            }
        }
        return true;
    }

    private static boolean isIntegerInRange(Object value, long minimum, long maximum) {
        BigDecimal numeric = decimalValue(value);
        return numeric != null && numeric.stripTrailingZeros().scale() <= 0
                && numeric.compareTo(BigDecimal.valueOf(minimum)) >= 0
                && numeric.compareTo(BigDecimal.valueOf(maximum)) <= 0;
    }

    private static boolean isNonNegativeNumber(Object value) {
        BigDecimal numeric = decimalValue(value);
        return numeric != null && numeric.signum() >= 0;
    }

    private static BigDecimal decimalValue(Object value) {
        if (!(value instanceof Number)) return null;
        try {
            return value instanceof KingJsonNumber
                    ? new BigDecimal(((KingJsonNumber) value).lexeme)
                    : new BigDecimal(value.toString());
        } catch (NumberFormatException invalidNumber) {
            return null;
        }
    }

    private static boolean isJsonNumber(Object value) {
        return value instanceof Number && Double.isFinite(((Number) value).doubleValue());
    }

    private static boolean hasWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) return true;
        }
        return false;
    }

    private static boolean isValidIpCidr(String value) {
        if (value == null || value.isEmpty() || value.indexOf('%') >= 0) return false;
        int slash = value.indexOf('/');
        String address = slash < 0 ? value : value.substring(0, slash);
        if (slash >= 0) {
            if (slash != value.lastIndexOf('/') || slash == 0 || slash == value.length() - 1) return false;
            // IPv4-mapped and IPv4-compatible IPv6 CIDRs still use a
            // 128-bit address family; the embedded dotted quad is validated
            // by the IPv6 literal parser below.
            String prefixText = value.substring(slash + 1);
            for (int i = 0; i < prefixText.length(); i++) {
                char ch = prefixText.charAt(i);
                if (ch < '0' || ch > '9') return false;
            }
            try {
                int prefix = Integer.parseInt(prefixText);
                int maximumPrefix = address.indexOf(':') >= 0 ? 128 : 32;
                if (prefix < 0 || prefix > maximumPrefix) return false;
            } catch (NumberFormatException invalid) {
                return false;
            }
        }
        if (address.indexOf(':') >= 0) return isValidIpv6Literal(address);
        String[] octets = address.split("\\.", -1);
        if (octets.length != 4) return false;
        if (address.indexOf(':') < 0 && address.indexOf('.') < 0) return false;
        for (String octet : octets) {
            if (octet.isEmpty() || octet.length() > 3) return false;
            for (int i = 0; i < octet.length(); i++) {
                char ch = octet.charAt(i);
                if (ch < '0' || ch > '9') return false;
            }
            try {
                if (Integer.parseInt(octet) > 255) return false;
            } catch (NumberFormatException invalid) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidIpv6Literal(String address) {
        if (address.isEmpty()) return false;
        // An embedded IPv4 dotted-quad is legal only as the final 32 bits.
        int dot = address.lastIndexOf('.');
        if (dot >= 0 && dot < address.lastIndexOf(':')) return false;
        int compression = address.indexOf("::");
        if (compression >= 0) {
            if (compression != address.lastIndexOf("::")
                    || address.indexOf(":::") >= 0) return false;
            String left = address.substring(0, compression);
            String right = address.substring(compression + 2);
            int leftGroups = countIpv6Groups(left);
            int rightGroups = countIpv6Groups(right);
            // Compression must replace at least one 16-bit group.
            return leftGroups >= 0 && rightGroups >= 0
                    && leftGroups + rightGroups < 8;
        }
        return countIpv6Groups(address) == 8;
    }

    private static int countIpv6Groups(String side) {
        if (side.isEmpty()) return 0;
        if (side.charAt(0) == ':' || side.charAt(side.length() - 1) == ':') return -1;
        String[] groups = side.split(":", -1);
        int count = 0;
        for (int index = 0; index < groups.length; index++) {
            String group = groups[index];
            if (group.isEmpty()) return -1;
            if (group.indexOf('.') >= 0) {
                if (index != groups.length - 1 || !isValidIpv4Literal(group)) return -1;
                count += 2;
                continue;
            }
            if (group.length() > 4) return -1;
            for (int i = 0; i < group.length(); i++) {
                char ch = group.charAt(i);
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
                        || (ch >= 'A' && ch <= 'F'))) return -1;
            }
            count++;
        }
        return count;
    }

    private static boolean isValidIpv4Literal(String address) {
        String[] octets = address.split("\\\\.", -1);
        if (octets.length != 4) return false;
        for (String octet : octets) {
            if (octet.isEmpty() || octet.length() > 3) return false;
            int value = 0;
            for (int i = 0; i < octet.length(); i++) {
                char digit = octet.charAt(i);
                if (digit < '0' || digit > '9') return false;
                value = value * 10 + digit - '0';
            }
            if (value > 255) return false;
        }
        return true;
    }

    private static boolean isValidSha256Pin(String value) {
        return sha256PinIdentity(value) != null;
    }

    /** Returns a canonical lowercase hexadecimal identity for a 32-byte SHA-256 pin. */
    private static String sha256PinIdentity(String value) {
        if (value == null || value.isEmpty()) return null;
        if (value.matches("(?i)[0-9a-f]{64}")) return value.toLowerCase(Locale.ROOT);
        // Accept either standard or URL-safe Base64, but never a mixed alphabet.
        boolean standard = value.indexOf('+') >= 0 || value.indexOf('/') >= 0;
        boolean urlSafe = value.indexOf('-') >= 0 || value.indexOf('_') >= 0;
        if (standard && urlSafe) return null;
        String normalized = value.replace('-', '+').replace('_', '/');
        if (!normalized.matches("[A-Za-z0-9+/]{43}=?")) return null;
        try {
            byte[] decoded = java.util.Base64.getDecoder().decode(normalized);
            if (decoded.length != 32) return null;
            String canonical = java.util.Base64.getEncoder().withoutPadding().encodeToString(decoded);
            if (!canonical.equals(normalized.replaceAll("=$", ""))) return null;
            StringBuilder hex = new StringBuilder(64);
            for (byte octet : decoded) {
                hex.append(Character.forDigit((octet >>> 4) & 0x0f, 16));
                hex.append(Character.forDigit(octet & 0x0f, 16));
            }
            return hex.toString();
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    private static boolean isValidAlpnToken(String value) {
        if (value == null || value.isEmpty()) return false;
        // RFC 7301 bounds each opaque protocol identifier to 1..255 octets,
        // not Java UTF-16 code units. Measure the exact UTF-8 representation
        // passed through the JSON/native boundary.
        if (value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 255) return false;
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            // Do not let malformed UTF-16 be silently replaced during UTF-8
            // encoding; preserve all valid opaque extension identifiers.
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return false;
                }
                i++;
                continue;
            }
            if (Character.isLowSurrogate(ch)) return false;
            if (Character.isWhitespace(ch) || Character.isISOControl(ch)) return false;
        }
        return true;
    }

    private static boolean isValidRoutingNetwork(String expression) {
        if (expression == null || expression.trim().isEmpty()) return false;
        boolean tcp = false;
        boolean udp = false;
        for (String transport : expression.split(",", -1)) {
            String token = transport.trim();
            if ("tcp".equals(token)) {
                if (tcp) return false;
                tcp = true;
            } else if ("udp".equals(token)) {
                if (udp) return false;
                udp = true;
            } else {
                return false;
            }
        }
        return tcp || udp;
    }

    private static boolean isValidPortExpression(String expression) {
        if (expression == null || expression.trim().isEmpty()) return false;
        String[] parts = expression.split(",", -1);
        for (String part : parts) {
            String token = part.trim();
            if (token.isEmpty()) return false;
            int separator = token.indexOf('-');
            if (separator >= 0 && separator != token.lastIndexOf('-')) return false;
            String first = separator < 0 ? token : token.substring(0, separator).trim();
            String last = separator < 0 ? first : token.substring(separator + 1).trim();
            if (!isPortNumber(first) || !isPortNumber(last)) return false;
            try {
                int start = Integer.parseInt(first);
                int end = Integer.parseInt(last);
                if (start > end) return false;
            } catch (NumberFormatException invalid) {
                return false;
            }
        }
        return true;
    }

    private static boolean isPortNumber(String value) {
        if (value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') return false;
        }
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException invalid) {
            return false;
        }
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
