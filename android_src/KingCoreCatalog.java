package com.kingvpn.king_vpn;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Honest classification of every adapter identity the service registers.
 *
 * CANONICAL_CORE: has its own adapter and its own runtime library.
 * PROFILE_ON_RUNTIME: a protocol profile executed by another core's runtime. It is not a separate engine.
 * COMPAT_ALIAS: a second identity kept only for compatibility; the canonical identity is the one that runs.
 *
 * runtimeVerified is false for every entry in this environment: no runtime has been executed on a device.
 * The catalog states identity and ownership; it never promotes a registration to a verified runtime.
 */
public final class KingCoreCatalog {

    public enum Kind { CANONICAL_CORE, PROFILE_ON_RUNTIME, COMPAT_ALIAS }

    public static final class Entry {
        public final String adapterId;
        public final Kind kind;
        /** The canonical identity whose runtime executes this entry. */
        public final String runtimeOwner;
        public final boolean runtimeVerified;

        Entry(String adapterId, Kind kind, String runtimeOwner) {
            this.adapterId = adapterId;
            this.kind = kind;
            this.runtimeOwner = runtimeOwner;
            this.runtimeVerified = false;
        }
    }

    private static final Map<String, Entry> ENTRIES;

    static {
        Map<String, Entry> m = new LinkedHashMap<>();
        put(m, new Entry(KingCoreIds.XRAY, Kind.CANONICAL_CORE, KingCoreIds.XRAY));
        put(m, new Entry(KingCoreIds.SING_BOX, Kind.CANONICAL_CORE, KingCoreIds.SING_BOX));
        put(m, new Entry(KingCoreIds.AMNEZIAWG, Kind.CANONICAL_CORE, KingCoreIds.AMNEZIAWG));
        put(m, new Entry(KingCoreIds.NTHLINK, Kind.CANONICAL_CORE, KingCoreIds.NTHLINK));
        put(m, new Entry(KingCoreIds.HYSTERIA2, Kind.PROFILE_ON_RUNTIME, KingCoreIds.SING_BOX));
        put(m, new Entry(KingCoreIds.SHADOWSOCKS, Kind.PROFILE_ON_RUNTIME, KingCoreIds.SING_BOX));
        put(m, new Entry(KingCoreIds.WIREGUARD, Kind.PROFILE_ON_RUNTIME, KingCoreIds.SING_BOX));
        put(m, new Entry(KingCoreIds.SING_BOX_HYPHEN_ALIAS, Kind.COMPAT_ALIAS, KingCoreIds.SING_BOX));
        ENTRIES = Collections.unmodifiableMap(m);
    }

    private KingCoreCatalog() {
        throw new AssertionError("no instances");
    }

    private static void put(Map<String, Entry> m, Entry e) {
        m.put(e.adapterId, e);
    }

    /** All registered identities, in registration order. */
    public static Map<String, Entry> entries() {
        return ENTRIES;
    }

    /** The entry for an adapter id, or null when the id is not registered. */
    public static Entry find(String adapterId) {
        return adapterId == null ? null : ENTRIES.get(adapterId);
    }

    /** Number of distinct canonical identities (the seven the product defines). */
    public static int canonicalIdentityCount() {
        java.util.Set<String> ids = new java.util.HashSet<>();
        for (Entry e : ENTRIES.values()) {
            if (e.kind != Kind.COMPAT_ALIAS) ids.add(e.adapterId);
        }
        return ids.size();
    }
}
