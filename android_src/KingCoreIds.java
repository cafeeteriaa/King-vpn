package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Single source of truth for the seven runtime identities KING VPN can execute,
 * plus the input aliases accepted from saved profiles and older callers.
 *
 * Canonical IDs must match the Dart profile detector (lib/own_vpn.dart,
 * ownVpnDetectCoreId) and the adapters registered in KingVpnService. This class
 * only normalizes names; it never selects a runtime and never promotes an alias
 * to an executable backend on its own.
 */
public final class KingCoreIds {
    public static final String XRAY = "xray";
    public static final String SING_BOX = "sing_box";
    public static final String AMNEZIAWG = "amneziawg";
    public static final String NTHLINK = "nthlink";
    public static final String HYSTERIA2 = "hysteria2";
    public static final String SHADOWSOCKS = "shadowsocks";
    public static final String WIREGUARD = "wireguard";

    /** Adapter id registered only as a compatibility alias of SING_BOX. */
    public static final String SING_BOX_HYPHEN_ALIAS = "sing-box";

    private static final Set<String> CANONICAL = Collections.unmodifiableSet(
            new LinkedHashSet<>(java.util.Arrays.asList(
                    XRAY, SING_BOX, AMNEZIAWG, NTHLINK, HYSTERIA2, SHADOWSOCKS, WIREGUARD)));

    private static final Map<String, String> ALIASES;

    static {
        Map<String, String> aliases = new LinkedHashMap<>();
        aliases.put("leaf", NTHLINK);
        aliases.put("ss", SHADOWSOCKS);
        aliases.put("wg", WIREGUARD);
        aliases.put("hysteria", HYSTERIA2);
        aliases.put(SING_BOX_HYPHEN_ALIAS, SING_BOX);
        aliases.put("amnezia-wg", AMNEZIAWG);
        ALIASES = Collections.unmodifiableMap(aliases);
    }

    private KingCoreIds() {
        throw new AssertionError("no instances");
    }

    /** The seven executable identities, in a stable order. */
    public static Set<String> canonical() {
        return CANONICAL;
    }

    /** Input aliases that map to a canonical identity. */
    public static Map<String, String> aliases() {
        return ALIASES;
    }

    public static boolean isCanonical(String id) {
        return id != null && CANONICAL.contains(id);
    }

    /**
     * Normalizes a requested core name. Blank or missing input selects XRAY, which
     * preserves older saved profiles. Known aliases map to their canonical ID.
     * Unknown names are returned lowercase and unchanged, so the registry can
     * fail closed on them instead of silently running Xray.
     */
    public static String normalize(String raw) {
        String requested = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (requested.isEmpty()) return XRAY;
        String mapped = ALIASES.get(requested);
        return mapped != null ? mapped : requested;
    }

    /** Like normalize(), but throws for anything that is not a canonical identity. */
    public static String requireCanonical(String raw) {
        String id = normalize(raw);
        if (!CANONICAL.contains(id)) {
            throw new IllegalArgumentException("unknown core identity: " + id);
        }
        return id;
    }
}
