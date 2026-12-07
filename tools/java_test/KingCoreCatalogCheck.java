package com.kingvpn.king_vpn;

/** Session 31: the core catalog describes the real identities, and never claims a runtime is verified. */
public final class KingCoreCatalogCheck {
    private static int checks = 0;

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        for (String id : KingCoreIds.canonical()) {
            check(KingCoreCatalog.find(id) != null, "canonical identity " + id + " is in the catalog");
        }
        check(KingCoreCatalog.canonicalIdentityCount() == 7, "the catalog has exactly seven canonical identities");

        check(KingCoreCatalog.find("xray").kind == KingCoreCatalog.Kind.CANONICAL_CORE, "xray is a canonical core");
        check(KingCoreCatalog.find("amneziawg").kind == KingCoreCatalog.Kind.CANONICAL_CORE, "amneziawg is a canonical core");
        check(KingCoreCatalog.find("nthlink").kind == KingCoreCatalog.Kind.CANONICAL_CORE, "nthlink (Leaf) is a canonical core");
        check(KingCoreCatalog.find("sing_box").kind == KingCoreCatalog.Kind.CANONICAL_CORE, "sing_box is a canonical core");

        for (String profile : new String[] {"hysteria2", "shadowsocks", "wireguard"}) {
            KingCoreCatalog.Entry e = KingCoreCatalog.find(profile);
            check(e.kind == KingCoreCatalog.Kind.PROFILE_ON_RUNTIME, profile + " is a profile, not an engine");
            check("sing_box".equals(e.runtimeOwner), profile + " is executed by the sing-box runtime");
        }

        KingCoreCatalog.Entry alias = KingCoreCatalog.find("sing-box");
        check(alias != null && alias.kind == KingCoreCatalog.Kind.COMPAT_ALIAS, "sing-box is a compatibility alias");
        check("sing_box".equals(alias.runtimeOwner), "the alias runs on the canonical sing_box runtime");
        check("sing_box".equals(KingCoreIds.normalize("sing-box")), "normalize() maps the alias to the canonical id");

        for (KingCoreCatalog.Entry e : KingCoreCatalog.entries().values()) {
            check(!e.runtimeVerified, e.adapterId + " is never marked runtime-verified in this environment");
            check(KingCoreIds.isCanonical(e.runtimeOwner), e.adapterId + " names a canonical runtime owner");
        }

        check(KingCoreCatalog.find("not-a-core") == null, "an unknown id is not in the catalog");
        check(KingCoreCatalog.find(null) == null, "a null id is not in the catalog");

        System.out.println("OK KingCoreCatalogCheck " + checks + " checks");
    }
}
