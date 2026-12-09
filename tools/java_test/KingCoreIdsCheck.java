package com.kingvpn.king_vpn;

import java.util.Arrays;

/**
 * Plain-Java regression checks for the core-neutral contract. Compiled and run by
 * test/test_core_identity_contract.py with the JDK's own javac; no Android SDK needed.
 */
public final class KingCoreIdsCheck {
    private static int checks = 0;

    private static void expect(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError("check failed: " + what);
    }

    private static void expectEq(String want, String got, String what) {
        expect(want == null ? got == null : want.equals(got),
                what + " want=" + want + " got=" + got);
    }

    private static void expectThrows(Runnable r, String what) {
        try {
            r.run();
        } catch (IllegalArgumentException | IllegalStateException expected) {
            checks++;
            return;
        }
        throw new AssertionError("expected exception: " + what);
    }

    public static void main(String[] args) {
        expect(KingCoreIds.canonical().size() == 7, "exactly seven canonical identities");
        expect(KingCoreIds.canonical().containsAll(Arrays.asList(
                "xray", "sing_box", "amneziawg", "nthlink", "hysteria2", "shadowsocks", "wireguard")),
                "canonical set contents");

        expectEq("xray", KingCoreIds.normalize(null), "null selects xray");
        expectEq("xray", KingCoreIds.normalize("   "), "blank selects xray");
        expectEq("nthlink", KingCoreIds.normalize(" LEAF "), "leaf alias with case/space");
        expectEq("shadowsocks", KingCoreIds.normalize("ss"), "ss alias");
        expectEq("wireguard", KingCoreIds.normalize("wg"), "wg alias");
        expectEq("hysteria2", KingCoreIds.normalize("hysteria"), "hysteria alias");
        expectEq("sing_box", KingCoreIds.normalize("sing-box"), "sing-box alias");
        expectEq("amneziawg", KingCoreIds.normalize("amnezia-wg"), "amnezia-wg alias");
        expectEq("amneziawg", KingCoreIds.normalize("AmneziaWG"), "amneziawg case-insensitive");
        expectEq("xray2", KingCoreIds.normalize("XRAY2"), "unknown passes through lowercase");

        for (String raw : Arrays.asList(null, "", "ss", "LEAF", "wg", "unknown", "sing-box", "amnezia-wg")) {
            String once = KingCoreIds.normalize(raw);
            expectEq(once, KingCoreIds.normalize(once), "normalize is idempotent for " + raw);
        }

        // Exact alias table: every legacy name maps to its canonical identity, nothing extra.
        java.util.Map<String, String> expectedAliases = new java.util.LinkedHashMap<>();
        expectedAliases.put("leaf", "nthlink");
        expectedAliases.put("ss", "shadowsocks");
        expectedAliases.put("wg", "wireguard");
        expectedAliases.put("hysteria", "hysteria2");
        expectedAliases.put("sing-box", "sing_box");
        expectedAliases.put("amnezia-wg", "amneziawg");
        expect(KingCoreIds.aliases().equals(expectedAliases), "alias table equals the legacy migration set");
        for (java.util.Map.Entry<String, String> e : expectedAliases.entrySet()) {
            expectEq(e.getValue(), KingCoreIds.normalize(e.getKey()), "legacy alias " + e.getKey());
            expectEq(e.getValue(), KingCoreIds.normalize(e.getKey().toUpperCase(java.util.Locale.ROOT)), "upper-case alias " + e.getKey());
        }

        expect(KingCoreIds.isCanonical("sing_box"), "sing_box canonical");
        expect(!KingCoreIds.isCanonical("sing-box"), "alias is not canonical");
        expect(!KingCoreIds.isCanonical(null), "null not canonical");

        expectThrows(() -> KingCoreIds.requireCanonical("xray2"), "unknown identity rejected");
        expectThrows(() -> KingCoreIds.requireCanonical("leafy"), "unknown alias-like rejected");
        expectEq("nthlink", KingCoreIds.requireCanonical("leaf"), "requireCanonical resolves alias");

        // Registry behaviour: duplicate rejection and unknown lookup fail closed.
        KingCoreAdapterRegistry registry = new KingCoreAdapterRegistry();
        registry.register(stub("xray"));
        registry.register(stub("nthlink"));
        expectThrows(() -> registry.register(stub("xray")), "duplicate registration rejected");
        expectThrows(() -> registry.require("wireguard"), "unregistered identity rejected");
        expect(registry.registeredIds().containsAll(Arrays.asList("xray", "nthlink")), "registered ids listed");
        expectThrows(() -> registry.register(stub("Bad Id")), "invalid id rejected");

        System.out.println("KingCoreIdsCheck OK: " + checks + " checks");
    }

    private static KingCoreAdapter stub(String id) {
        return new KingCoreAdapter() {
            public String id() { return id; }
            public boolean isRunning() { return false; }
            public boolean start(KingCoreSession session, int tunFd) { return false; }
            public void stop() { }
        };
    }
}
