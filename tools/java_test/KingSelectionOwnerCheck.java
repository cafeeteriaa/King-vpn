package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;

/**
 * Behaviour of the single selection owner: payload validation before any mutation, the Dart start-payload data
 * path, the gate default (off), legacy preservation, real budget charging, cache without charge, cancellation and
 * BUDGET_EXHAUSTED fallback. Pure Java; the owner does not touch Android.
 */
public final class KingSelectionOwnerCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final KingCapabilityState.Evidence FULL =
            new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);

    private static void check(boolean cond, String name) {
        checks++;
        if (!cond) {
            System.out.println("check failed: " + name);
            System.exit(1);
        }
    }

    private static void expectIae(Runnable r, String name) {
        checks++;
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        System.out.println("check failed (no IAE): " + name);
        System.exit(1);
    }

    private static String vlessOut(String tag, String host) {
        return "{\"type\":\"vless\",\"tag\":\"" + tag + "\",\"server\":\"" + host
                + "\",\"server_port\":443,\"uuid\":\"" + UUID + "\"}";
    }

    private static String wrap(String outbound) {
        return "{\"outbounds\":[" + outbound + "]}";
    }

    /** One payload entry in the shape Dart sends (config, remark, addr, port, coreId). */
    private static String entry(String config, String remark, String coreId) {
        return "{\"config\":\"" + config.replace("\"", "\\\"") + "\",\"remark\":\"" + remark
                + "\",\"addr\":\"x.example\",\"port\":\"443\",\"coreId\":\"" + coreId + "\"}";
    }

    private static KingFailoverPlanner.Candidate legacy(String config) {
        return KingFailoverPlanner.Candidate.create(config, "legacy", "legacy.example", "443", "xray");
    }

    /** Three fresh passing runs for one config: the live measurement path a verified resource needs (session 25). */
    private static void fresh(KingSelectionOwner o, String cfg, String tag) {
        for (int i = 0; i < 3; i++) {
            o.evidence().record(new KingTransportMeasurement(cfg, "xray", tag + "-good-" + i, NOW - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        }
    }

    public static void main(String[] args) {
        // 1. Malformed payloads are refused before any registry change.
        KingSelectionOwner o0 = new KingSelectionOwner(true);
        long rev0 = o0.registry().revision();
        expectIae(() -> o0.ingest("[{\"config\":", "xray", NOW), "malformed json");
        check(o0.registry().revision() == rev0, "malformed json leaves registry unchanged");
        expectIae(() -> o0.ingest("{\"config\":\"x\"}", "xray", NOW), "non-list payload");
        check(o0.registry().revision() == rev0, "non-list payload leaves registry unchanged");
        String valid = wrap(vlessOut("p1", "a.example"));
        String badSecond = "[" + entry(valid, "ok", "xray") + ",{\"remark\":\"no config\"}]";
        expectIae(() -> o0.ingest(badSecond, "xray", NOW), "entry without config");
        check(o0.registry().revision() == rev0, "a bad later entry does not register the good earlier one");
        StringBuilder many = new StringBuilder("[");
        for (int i = 0; i < 96; i++) {
            if (i > 0) many.append(',');
            many.append(entry(valid, "r" + i, "xray"));
        }
        many.append(']');
        KingSelectionOwner.IngestResult expanded = o0.ingest(many.toString(), "xray", NOW);
        check(expanded.accepted == 1 && expanded.merged == 95 && expanded.rejected == 0,
                "all 96 entries are ingested; duplicate targets merge instead of being truncated");
        check(o0.registry().revision() > rev0, "expanded payload reaches the registry");

        // 2. Valid start payload registers ONLINE resources that are not yet selectable.
        KingSelectionOwner o1 = new KingSelectionOwner(true);
        String payload = "[" + entry(wrap(vlessOut("p1", "a.example")), "p1", "xray") + ","
                + entry(wrap(vlessOut("p2", "b.example")), "p2", "xray") + "]";
        KingSelectionOwner.IngestResult first = o1.ingest(payload, "xray", NOW);
        check(first.accepted == 2 && first.rejected == 0, "two valid entries accepted");
        check(o1.registry().stats().verified == 0, "ingested entries are not VERIFIED");
        KingSelectionOwner.IngestResult again = o1.ingest(payload, "xray", NOW);
        check(again.merged == 2 && again.accepted == 0, "identical payload merges instead of duplicating");

        // 2a. Explicit source provenance survives ingestion; unknown source metadata is rejected atomically.
        KingSelectionOwner sourceAware = new KingSelectionOwner(false);
        String offlineEntry = entry(wrap(vlessOut("offline", "offline.example")), "offline", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceKind\":\"ONLINE\",\"sourceId\":\"feed:provider-a\"}");
        String personalEntry = entry(wrap(vlessOut("personal", "personal.example")), "personal", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceKind\":\"PERSONAL\"}");
        KingSelectionOwner.IngestResult sourced = sourceAware.ingest("[" + offlineEntry + "," + personalEntry + "]", "xray", NOW);
        check(sourced.accepted == 2, "explicit offline and personal sources are accepted");
        check(sourceAware.registry().stats().byKind.get("OFFLINE") == 1
                && sourceAware.registry().stats().byKind.get("PERSONAL") == 1,
                "explicit source kinds are retained in registry accounting");
        long sourceRevision = sourceAware.registry().revision();
        String unknownSource = entry(wrap(vlessOut("unknown", "unknown.example")), "unknown", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceKind\":\"REMOTE\"}");
        expectIae(() -> sourceAware.ingest("[" + offlineEntry + "," + unknownSource + "]", "xray", NOW),
                "unknown source kind");
        check(sourceAware.registry().revision() == sourceRevision,
                "unknown source metadata is rejected before any registry mutation");

        KingSelectionOwner perSource = new KingSelectionOwner(false);
        String providerEntry = entry(wrap(vlessOut("provider", "provider.example")), "provider", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceKind\":\"ONLINE\",\"sourceId\":\"feed:provider-a\"}");
        KingSelectionOwner.IngestResult providerResult = perSource.ingest("[" + providerEntry + "]", "xray", NOW);
        check(providerResult.accepted == 1, "per-entry source id is accepted");
        String providerId = perSource.registry().page("xray", null, 10).resourceIds.get(0);
        check(perSource.registry().view(providerId).sources.contains("online:feed:provider-a"),
                "per-entry source id is retained in resource provenance");
        long perSourceRevision = perSource.registry().revision();
        String invalidSourceId = entry(wrap(vlessOut("bad-source", "bad-source.example")), "bad-source", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceId\":7}");
        expectIae(() -> perSource.ingest("[" + providerEntry + "," + invalidSourceId + "]", "xray", NOW),
                "non-string per-entry source id");
        check(perSource.registry().revision() == perSourceRevision,
                "invalid per-entry source metadata is rejected before registry mutation");

        String invalidCoreId = entry(wrap(vlessOut("bad-core", "bad-core.example")), "bad-core", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":7}");
        expectIae(() -> perSource.ingest("[" + providerEntry + "," + invalidCoreId + "]", "xray", NOW),
                "non-string per-entry core id");
        check(perSource.registry().revision() == perSourceRevision,
                "invalid core identity is rejected before registry mutation");

        String incompatibleCoreEntry = entry(wrap(vlessOut("incompatible", "incompatible.example")),
                "incompatible", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"wireguard\"}");
        expectIae(() -> perSource.ingest("[" + providerEntry + "," + incompatibleCoreEntry + "]", "xray", NOW),
                "incompatible later core id");
        check(perSource.registry().revision() == perSourceRevision,
                "incompatible later core is rejected before the earlier valid entry mutates registry");

        String unicodeBlankCoreEntry = entry(wrap(vlessOut("unicode-blank-core", "unicode-blank-core.example")),
                "unicode-blank-core", "xray")
                .replace("\\\"coreId\\\":\\\"xray\\\"}", "\\\"coreId\\\":\\\"  \\\"}");
        KingSelectionOwner unicodeCoreOwner = new KingSelectionOwner(false);
        KingSelectionOwner.IngestResult unicodeCoreResult = unicodeCoreOwner.ingest(
                "[" + unicodeBlankCoreEntry + "]", "xray", NOW);
        check(unicodeCoreResult.accepted == 1 && unicodeCoreResult.rejected == 0,
                "Unicode whitespace-only core ID falls back to the supplied default core");

        String blankSourceId = entry(wrap(vlessOut("blank-source", "blank-source.example")), "blank-source", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceId\":\"   \"}");
        expectIae(() -> perSource.ingest("[" + providerEntry + "," + blankSourceId + "]", "xray", NOW),
                "blank per-entry source id");
        check(perSource.registry().revision() == perSourceRevision,
                "blank source identity is rejected before registry mutation");

        String unicodeBlankSourceId = entry(wrap(vlessOut("unicode-blank-source", "unicode-blank-source.example")),
                "unicode-blank-source", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceId\":\"  \"});
        expectIae(() -> perSource.ingest("[" + providerEntry + "," + unicodeBlankSourceId + "]", "xray", NOW),
                "Unicode whitespace-only per-entry source id");
        check(perSource.registry().revision() == perSourceRevision,
                "Unicode blank source identity is rejected before registry mutation");

        KingSelectionOwner defaultPersonal = new KingSelectionOwner(false);
        KingSelectionOwner.IngestResult defaulted = defaultPersonal.ingest(
                "[" + entry(wrap(vlessOut("default-personal", "default-personal.example")),
                        "default-personal", "xray") + "]",
                "xray", KingResourceRegistry.Kind.PERSONAL, NOW);
        check(defaulted.accepted == 1, "explicit default source kind accepts legacy-shaped entries");
        check(defaultPersonal.registry().stats().byKind.get("PERSONAL") == 1,
                "caller-supplied default source kind is retained when payload omits sourceKind");

        KingSelectionOwner scannerSource = new KingSelectionOwner(false);
        String scannerEntry = entry(wrap(vlessOut("scanner", "scanner.example")), "scanner", "xray")
                .replace("\"coreId\":\"xray\"}", "\"coreId\":\"xray\",\"sourceKind\":\" scanner \"}");
        KingSelectionOwner.IngestResult scanned = scannerSource.ingest("[" + scannerEntry + "]", "xray", NOW);
        check(scanned.accepted == 1
                && scannerSource.registry().stats().byKind.get("SCANNER") == 1,
                "scanner source kind is normalized without losing provenance");

        expectIae(() -> defaultPersonal.ingest("[]", "xray", (KingResourceRegistry.Kind) null, NOW),
                "null default source kind");

        // 3. Gate is off by default: the legacy order is returned as the same instance, no budget charged.
        KingSelectionOwner o2 = new KingSelectionOwner(false);
        check(!o2.isEnabled(), "gate is off by default");
        List<KingFailoverPlanner.Candidate> legacyOrder = new ArrayList<>();
        legacyOrder.add(legacy("legacy-cfg"));
        KingStageBudget b2 = new KingStageBudget();
        KingSelectionGate.Decision off = o2.choose("xray", NOW, null, legacyOrder, b2);
        check(off.source == KingSelectionGate.Source.LEGACY_FLAG_OFF, "flag off returns legacy source");
        check(off.order == legacyOrder, "flag off returns the same legacy list instance");
        check(b2.used(KingStageBudget.Stage.EVIDENCE) == 0 && b2.used(KingStageBudget.Stage.SCAN) == 0,
                "flag off charges no budget");

        // 4. Gate on but nothing verified (the real state after ingestion): fallback EMPTY, legacy order intact.
        KingSelectionOwner o3 = new KingSelectionOwner(true);
        o3.ingest(payload, "xray", NOW);
        KingSelectionGate.Decision empty = o3.choose("xray", NOW, null, legacyOrder, null);
        check(empty.source == KingSelectionGate.Source.LEGACY_FALLBACK && "EMPTY".equals(empty.reason),
                "unverified ingested resources fall back to legacy as EMPTY");
        check(empty.order == legacyOrder, "fallback returns the same legacy list instance");

        // 5. Verified resource through the real verification path: PIPELINE source and the candidate is in the order.
        KingSelectionOwner o4 = new KingSelectionOwner(true);
        String uri = "vless://" + UUID + "@c.example:443?security=tls#c";
        KingResourceRegistry.AddResult added = o4.registry().add(uri, "xray",
                KingResourceRegistry.Kind.ONLINE, "test", NOW);
        check(added.status == KingResourceRegistry.AddStatus.ADDED, "uri resource added");
        check(o4.registry().markVerified(added.resourceIds.get(0), FULL, NOW), "resource verified with evidence");
        for (int i = 0; i < 3; i++) {
            o4.evidence().record(new KingTransportMeasurement(uri, "xray", "c-good-" + i, NOW - 100 + i,
                    KingTransportMeasurement.Failure.NONE, 20.0, 1_048_576L, 1_000_000_000L, 3, 0,
                    true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        }
        KingSelectionGate.Decision pipe = o4.choose("xray", NOW, null, legacyOrder, null);
        check(pipe.source == KingSelectionGate.Source.PIPELINE, "verified resource selects the pipeline path");
        boolean found = false;
        for (KingFailoverPlanner.Candidate c : pipe.order) if (c.config.equals(uri)) found = true;
        check(found, "verified candidate is in the pipeline order");

        // 6. Budget charging on the real evidence path, exhaustion is explicit, nothing cached.
        KingSelectionOwner o5 = new KingSelectionOwner(true);
        KingResourceRegistry.AddResult a5 = o5.registry().add(uri, "xray",
                KingResourceRegistry.Kind.ONLINE, "test", NOW);
        o5.registry().markVerified(a5.resourceIds.get(0), FULL, NOW);
        fresh(o5, uri, "a5");
        String uri2 = "vless://" + UUID + "@d.example:443?security=tls#d";
        KingResourceRegistry.AddResult a6 = o5.registry().add(uri2, "xray",
                KingResourceRegistry.Kind.ONLINE, "test", NOW);
        o5.registry().markVerified(a6.resourceIds.get(0), FULL, NOW);
        fresh(o5, uri2, "a6");
        KingStageBudget tight = new KingStageBudget(5_000, 2_000, 1, 50);
        KingSelectionGate.Decision exhausted = o5.choose("xray", NOW, null, legacyOrder, tight);
        check(exhausted.source == KingSelectionGate.Source.LEGACY_FALLBACK
                && "BUDGET_EXHAUSTED".equals(exhausted.reason), "exhausted evidence budget is reported explicitly");
        check(exhausted.order == legacyOrder, "exhausted run returns legacy order, not a partial ranking");
        check(tight.refusals(KingStageBudget.Stage.EVIDENCE) == 1, "one refused EVIDENCE charge recorded");

        // 7. Budget is charged once per candidate on success.
        KingStageBudget full = new KingStageBudget();
        KingSelectionGate.Decision okRun = o5.choose("xray", NOW, null, legacyOrder, full);
        check(okRun.source == KingSelectionGate.Source.PIPELINE, "sufficient budget selects the pipeline path");
        check(full.used(KingStageBudget.Stage.EVIDENCE) == 2, "EVIDENCE charged once per candidate (2)");

        // 8. Cache: an identical request after success consumes no EVIDENCE budget.
        KingStageBudget cached = new KingStageBudget(5_000, 2_000, 1, 50);
        KingSelectionGate.Decision hit = o5.choose("xray", NOW, null, legacyOrder, cached);
        check(hit.source == KingSelectionGate.Source.PIPELINE, "cached identical request still selects pipeline");
        check(cached.used(KingStageBudget.Stage.EVIDENCE) == 0, "cached result charges no EVIDENCE budget");

        // 9. Cancellation returns legacy, never a partial ranking.
        KingSelectionOwner o6 = new KingSelectionOwner(true);
        KingResourceRegistry.AddResult a7 = o6.registry().add(uri, "xray",
                KingResourceRegistry.Kind.ONLINE, "test", NOW);
        o6.registry().markVerified(a7.resourceIds.get(0), FULL, NOW);
        fresh(o6, uri, "a7");
        KingSelectionGate.Decision cancelled = o6.choose("xray", NOW, () -> true, legacyOrder, null);
        check(cancelled.source == KingSelectionGate.Source.LEGACY_FALLBACK
                && "CANCELLED".equals(cancelled.reason), "cancellation falls back to legacy");
        check(cancelled.order == legacyOrder, "cancelled run returns legacy order");
        KingSelectionGate.Decision afterCancel = o6.choose("xray", NOW, null, legacyOrder, null);
        check(afterCancel.source == KingSelectionGate.Source.PIPELINE, "cancelled run is not cached");

        // 10. Legacy preservation: a disabled owner never touches the registry or evidence.
        KingSelectionOwner o7 = new KingSelectionOwner(false);
        long rev7 = o7.registry().revision();
        o7.choose("xray", NOW, null, legacyOrder, null);
        check(o7.registry().revision() == rev7, "disabled owner does not mutate the registry");

        // 11. Gate default stays off in code.
        check(!KingSelectionGate.DEFAULT_ENABLED, "KingSelectionGate.DEFAULT_ENABLED is still false");

        System.out.println("OK KingSelectionOwnerCheck " + checks + " checks");
    }
}
