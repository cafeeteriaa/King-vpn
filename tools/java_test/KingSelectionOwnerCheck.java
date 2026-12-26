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

    private static String sourcedEntry(String config, String coreId, String sourceKind, String sourceId) {
        return "{\"config\":\"" + config.replace("\"", "\\\"") + "\",\"coreId\":\"" + coreId
                + "\",\"sourceKind\":\"" + sourceKind + "\",\"sourceId\":\"" + sourceId + "\"}";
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

        // Payload text and batch cardinality are not arbitrary ingest feature ceilings.
        String largeWhitespacePayload = "[" + " ".repeat(16 * 1024 * 1024) + "]";
        KingSelectionOwner.IngestResult largeWhitespace =
                o0.ingest(largeWhitespacePayload, "xray", NOW);
        check(largeWhitespace.accepted == 0 && o0.registry().revision() == rev0,
                "payload beyond former byte ceiling is accepted without registry mutation");

        String repeatedEntry = entry(wrap(vlessOut("p-large", "a.example")), "large", "xray");
        StringBuilder largeBatch = new StringBuilder("[");
        for (int i = 0; i < 20_001; i++) {
            if (i > 0) largeBatch.append(',');
            largeBatch.append(repeatedEntry);
        }
        largeBatch.append(']');
        KingSelectionOwner.IngestResult largeBatchResult =
                o0.ingest(largeBatch.toString(), "xray", NOW);
        check(largeBatchResult.accepted + largeBatchResult.merged
                        + largeBatchResult.rejected == 20_001,
                "batch beyond former item ceiling is processed entry by entry");
        expectIae(() -> o0.ingest("{\"config\":\"x\"}", "xray", NOW), "non-list payload");
        check(o0.registry().revision() == rev0, "non-list payload leaves registry unchanged");
        String valid = wrap(vlessOut("p1", "a.example"));
        String badSecond = "[" + entry(valid, "ok", "xray") + ",{\"remark\":\"no config\"}]";
        expectIae(() -> o0.ingest(badSecond, "xray", NOW), "entry without config");
        check(o0.registry().revision() == rev0, "a bad later entry does not register the good earlier one");
        expectIae(() -> o0.ingest("[" + entry(valid, "ok", "xray")
                + ",{\"config\":\"valid\",\"sourceKind\":\"NOT_A_KIND\"}]", "xray", NOW),
                "invalid later provenance");
        check(o0.registry().revision() == rev0,
                "invalid later provenance leaves registry unchanged");
        expectIae(() -> o0.ingest("[" + entry(valid, "ok", "xray")
                + ",{\\"config\\":\\"valid\\",\\"coreId\\":42}]", "xray", NOW),
                "invalid later coreId");
        check(o0.registry().revision() == rev0,
                "invalid later coreId leaves registry unchanged");
        expectIae(() -> o0.ingest("[" + entry(valid, "ok", "xray") + "]",
                "not-a-runtime", NOW), "invalid default core");
        check(o0.registry().revision() == rev0,
                "invalid default core leaves registry unchanged");
        expectIae(() -> o0.ingest("[" + sourcedEntry(valid, "not-a-runtime", "ONLINE", "bad-core") + "]",
                "xray", NOW), "unknown explicit core");
        check(o0.registry().revision() == rev0,
                "unknown explicit core leaves registry unchanged");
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
        check(o1.registry().stats().byKind.get("ONLINE") == 2,
                "legacy start payload defaults to ONLINE provenance");
        KingSelectionOwner.IngestResult again = o1.ingest(payload, "xray", NOW);
        check(again.merged == 2 && again.accepted == 0, "identical payload merges instead of duplicating");

        // 2b. Explicit provenance survives ingest instead of being flattened to ONLINE.
        KingSelectionOwner sourced = new KingSelectionOwner(true);
        String sourcedPayload = "[" +
                sourcedEntry(wrap(vlessOut("off", "offline.example")), "xray", "OFFLINE", "file-import") + "," +
                sourcedEntry(wrap(vlessOut("per", "personal.example")), "xray", "PERSONAL", "my-server") + "]";
        KingSelectionOwner.IngestResult sourcedResult = sourced.ingest(sourcedPayload, "xray", NOW);
        check(sourcedResult.accepted == 2 && sourcedResult.rejected == 0,
                "offline and personal source entries are ingested");
        check(sourced.registry().stats().byKind.get("OFFLINE") == 1
                        && sourced.registry().stats().byKind.get("PERSONAL") == 1,
                "OFFLINE and PERSONAL kinds are preserved in the registry");
        expectIae(() -> sourced.ingest("[" + sourcedEntry(valid, "xray", "NOT_A_KIND", "bad") + "]",
                "xray", NOW), "unknown source kind is refused");
        check(sourced.registry().stats().total == 2,
                "invalid provenance is rejected before any registry mutation");

        // 2c. The selection owner exposes authenticated, bounded continuation pages from its one registry.
        KingSelectionOwner paged = new KingSelectionOwner(true);
        String pageA = "vless://" + UUID + "@page-a.example:443?security=tls#a";
        String pageB = "vless://" + UUID + "@page-b.example:443?security=tls#b";
        String pageIdA = paged.registry().add(pageA, "xray", KingResourceRegistry.Kind.ONLINE, "page", NOW).resourceIds.get(0);
        String pageIdB = paged.registry().add(pageB, "xray", KingResourceRegistry.Kind.ONLINE, "page", NOW).resourceIds.get(0);
        check(paged.registry().markVerified(pageIdA, FULL, NOW)
                        && paged.registry().markVerified(pageIdB, FULL, NOW),
                "paged owner fixtures are verified");
        KingResourceRegistry.CheckedSelectableBatch pageOne =
                paged.selectableBatchChecked("xray", null, 1, NOW);
        check(pageOne.status == KingResourceRegistry.PageStatus.OK && pageOne.resources.size() == 1
                        && pageOne.scanned == 1 && pageOne.nextCursor != null,
                "owner returns one selectable resource and signed continuation");
        KingResourceRegistry.CheckedSelectableBatch pageTwo =
                paged.selectableBatchChecked("xray", pageOne.nextCursor, 1, NOW);
        check(pageTwo.status == KingResourceRegistry.PageStatus.OK && pageTwo.resources.size() == 1
                        && pageTwo.scanned == 1 && pageTwo.nextCursor == null,
                "owner resumes the next page without repeating the first resource");
        check(!pageOne.resources.get(0).resourceId.equals(pageTwo.resources.get(0).resourceId),
                "owner continuation has no duplicate resource");
        String altered = pageOne.nextCursor.substring(0, pageOne.nextCursor.length() - 1)
                + (pageOne.nextCursor.endsWith("0") ? "1" : "0");
        KingResourceRegistry.CheckedSelectableBatch invalidPage =
                paged.selectableBatchChecked("xray", altered, 1, NOW);
        check(invalidPage.status == KingResourceRegistry.PageStatus.TAMPERED_CURSOR
                        && invalidPage.resources.isEmpty() && invalidPage.nextCursor == null,
                "owner rejects a tampered cursor without restarting from page one");
        KingResourceRegistry.CheckedSelectableBatch invalidTime =
                paged.selectableBatchChecked("xray", null, 1, -1L);
        check(invalidTime.status == KingResourceRegistry.PageStatus.INVALID_TIMESTAMP
                        && invalidTime.resources.isEmpty(),
                "owner rejects a negative page timestamp explicitly");

        // Source-folder pages are independently authenticated and cannot cross folder boundaries.
        KingSelectionOwner folders = new KingSelectionOwner(true);
        String onlineUri = "vless://" + UUID + "@folder-online.example:443?security=tls#online";
        String personalUri = "vless://" + UUID + "@folder-personal.example:443?security=tls#personal";
        String offlineUri = "vless://" + UUID + "@folder-offline.example:443?security=tls#offline";
        String scannerUri = "vless://" + UUID + "@folder-scanner.example:443?security=tls#scanner";
        String onlineId = folders.registry().add(onlineUri, "xray",
                KingResourceRegistry.Kind.ONLINE, "feed", NOW).resourceIds.get(0);
        String personalId = folders.registry().add(personalUri, "xray",
                KingResourceRegistry.Kind.PERSONAL, "owner", NOW).resourceIds.get(0);
        String offlineId = folders.registry().add(offlineUri, "xray",
                KingResourceRegistry.Kind.OFFLINE, "import", NOW).resourceIds.get(0);
        String scannerId = folders.registry().add(scannerUri, "xray",
                KingResourceRegistry.Kind.SCANNER, "scanner-run", NOW).resourceIds.get(0);
        check(folders.registry().markVerified(onlineId, FULL, NOW)
                        && folders.registry().markVerified(personalId, FULL, NOW)
                        && folders.registry().markVerified(offlineId, FULL, NOW)
                        && folders.registry().markVerified(scannerId, FULL, NOW),
                "folder resources are verified before listing");
        // Named folder APIs share the same owner and preserve their source-kind boundaries.
        KingResourceRegistry.CheckedSelectableBatch namedOnline =
                folders.onlineResources("xray", null, 10, NOW);
        KingResourceRegistry.CheckedSelectableBatch namedOffline =
                folders.offlineResources("xray", null, 10, NOW);
        KingResourceRegistry.CheckedSelectableBatch namedPersonal =
                folders.personalResources("xray", null, 10, NOW);
        KingResourceRegistry.CheckedSelectableBatch namedScanner =
                folders.scannerResources("xray", null, 10, NOW);
        check(namedOnline.resources.size() == 1 && namedOnline.resources.get(0).resourceId.equals(onlineId),
                "onlineResources delegates to the owner-scoped ONLINE listing");
        check(namedOffline.resources.size() == 1 && namedOffline.resources.get(0).resourceId.equals(offlineId),
                "offlineResources delegates to the owner-scoped OFFLINE listing");
        check(namedPersonal.resources.size() == 1 && namedPersonal.resources.get(0).resourceId.equals(personalId),
                "personalResources delegates to the owner-scoped PERSONAL listing");
        check(namedScanner.resources.size() == 1 && namedScanner.resources.get(0).resourceId.equals(scannerId),
                "scannerResources returns only the verified SCANNER folder resource");

        KingResourceRegistry.CheckedSelectableBatch onlineFolder =
                folders.selectableBatchChecked("xray", null, 1, NOW, KingResourceRegistry.Kind.ONLINE);
        check(onlineFolder.status == KingResourceRegistry.PageStatus.OK
                        && onlineFolder.resources.size() == 1 && onlineFolder.nextCursor == null
                        && onlineFolder.resources.get(0).resourceId.equals(onlineId),
                "ONLINE folder returns only online resources");
        KingResourceRegistry.CheckedSelectableBatch personalFolder =
                folders.selectableBatchChecked("xray", null, 1, NOW, KingResourceRegistry.Kind.PERSONAL);
        check(personalFolder.status == KingResourceRegistry.PageStatus.OK
                        && personalFolder.resources.size() == 1 && personalFolder.nextCursor == null
                        && personalFolder.resources.get(0).resourceId.equals(personalId),
                "PERSONAL folder returns only personal resources");
        KingResourceRegistry.CheckedSelectableBatch offlineFolder =
                folders.selectableBatchChecked("xray", null, 1, NOW, KingResourceRegistry.Kind.OFFLINE);
        check(offlineFolder.status == KingResourceRegistry.PageStatus.OK
                        && offlineFolder.resources.size() == 1
                        && offlineFolder.resources.get(0).resourceId.equals(offlineId),
                "OFFLINE folder returns only offline resources");
        KingResourceRegistry.CheckedSelectableBatch crossFolderCursor =
                folders.selectableBatchChecked("xray", onlineFolder.nextCursor, 1, NOW,
                        KingResourceRegistry.Kind.PERSONAL);
        check(crossFolderCursor.status == KingResourceRegistry.PageStatus.TAMPERED_CURSOR
                        && crossFolderCursor.resources.isEmpty() && crossFolderCursor.nextCursor == null,
                "folder cursor cannot be replayed across source kinds");
        KingResourceRegistry.CheckedSelectableBatch allFolders =
                folders.selectableBatchChecked("xray", null, 10, NOW);
        check(allFolders.status == KingResourceRegistry.PageStatus.OK && allFolders.resources.size() == 4,
                "unfiltered resource listing remains backward compatible");

        KingResourceRegistry.FolderStats onlineStats =
                folders.folderStats("xray", KingResourceRegistry.Kind.ONLINE, NOW);
        KingResourceRegistry.FolderStats offlineStats =
                folders.folderStats("xray", KingResourceRegistry.Kind.OFFLINE, NOW);
        KingResourceRegistry.FolderStats personalStats =
                folders.folderStats("xray", KingResourceRegistry.Kind.PERSONAL, NOW);
        KingResourceRegistry.FolderStats scannerStats =
                folders.folderStats("xray", KingResourceRegistry.Kind.SCANNER, NOW);
        KingResourceRegistry.FolderStats combinedStats = folders.folderStats("xray", null, NOW);
        check(onlineStats.total == 1 && onlineStats.selectable == 1 && onlineStats.verified == 1,
                "ONLINE folder stats expose verified selectable count");
        check(offlineStats.total == 1 && offlineStats.selectable == 1,
                "OFFLINE folder stats remain isolated");
        check(personalStats.total == 1 && personalStats.selectable == 1,
                "PERSONAL folder stats remain isolated");
        check(scannerStats.total == 1 && scannerStats.selectable == 1,
                "SCANNER folder stats remain isolated");
        check(combinedStats.total == 4 && combinedStats.selectable == 4,
                "combined folder stats count the shared registry without duplicate records");
        check(combinedStats.verified == 4 && combinedStats.unverified == 0
                        && combinedStats.failed == 0 && combinedStats.expired == 0,
                "folder stats separate verified, unverified, failed and expired totals");
        check(combinedStats.discovered == 0 && combinedStats.pendingVerification == 0
                        && combinedStats.degraded == 0 && combinedStats.temporarilyFailed == 0
                        && combinedStats.recoveryPending == 0,
                "folder stats expose each recovery lifecycle bucket independently");
        expectIae(() -> folders.folderStats("xray", null, -1L), "negative folder stats timestamp rejected");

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
        check(found, "verified candidate is in the pipeline order");        java.util.Map<String, Object> selectionStats = o4.selectionDiagnosticsSnapshot();
        check(((Integer) selectionStats.get("schemaVersion")) == 1,
                "owner exposes versioned selection diagnostics");
        check(((Long) selectionStats.get("totalRuns")) == 1L
                        && ((Long) selectionStats.get("okRuns")) == 1L,
                "owner diagnostics reflect the successful pipeline run");
        boolean selectionStatsImmutable = false;
        try { selectionStats.put("totalRuns", 0L); }
        catch (UnsupportedOperationException expected) { selectionStatsImmutable = true; }
        check(selectionStatsImmutable, "owner selection diagnostics are immutable");
        java.util.Map<String, Object> gateStats = o4.selectionGateDiagnosticsSnapshot();
        check(((Integer) gateStats.get("schemaVersion")) == 1,
                "owner exposes versioned gate diagnostics");
        check(Boolean.TRUE.equals(gateStats.get("enabled"))
                        && ((Long) gateStats.get("totalDecisions")) == 1L
                        && ((Long) gateStats.get("pipelineDecisions")) == 1L,
                "gate diagnostics distinguish enabled pipeline decisions");
        boolean gateStatsImmutable = false;
        try { gateStats.put("totalDecisions", 0L); }
        catch (UnsupportedOperationException expected) { gateStatsImmutable = true; }
        check(gateStatsImmutable, "owner gate diagnostics are immutable");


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

        // IngestResult must not expose a mutable caller-owned list through its
        // read-only view. A snapshot remains stable even if the source is changed.
        List<String> mutableReasons = new ArrayList<>();
        mutableReasons.add("FIRST");
        KingSelectionOwner.IngestResult immutableReasons =
                new KingSelectionOwner.IngestResult(0, 0, 1, mutableReasons);
        mutableReasons.add("SECOND");
        check(immutableReasons.reasons.size() == 1
                        && "FIRST".equals(immutableReasons.reasons.get(0)),
                "ingest reasons must be defensively copied");
        boolean rejectedMutation = false;
        try {
            immutableReasons.reasons.add("THIRD");
        } catch (UnsupportedOperationException expected) {
            rejectedMutation = true;
        }
        check(rejectedMutation, "ingest reasons must be immutable");

        System.out.println("OK KingSelectionOwnerCheck " + checks + " checks");
    }
}
