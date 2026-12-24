package com.kingvpn.king_vpn;

import java.io.File;
import java.io.FileWriter;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class KingResourceRegistryCheck {
    private static int checks = 0;
    private static final long NOW = 20_000_000L;
    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final String VLESS_A = "vless://" + UUID + "@a.example:443?security=tls#A";
    private static final String VLESS_B = "vless://" + UUID + "@b.example:443?security=tls#B";
    private static final KingCapabilityState.Evidence FULL = new KingCapabilityState.Evidence(true, true, true, true, "tid", NOW);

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

    private static String host(int i) {
        return "h" + i + ".example";
    }

    private static String vless(String host) {
        return "vless://" + UUID + "@" + host + ":443?security=tls#n";
    }

    private static String repeat(String value, int count) {
        StringBuilder out = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) out.append(value);
        return out.toString();
    }

    private static void verify(KingResourceRegistry r, String id, long now) {
        check(r.markVerified(id, new KingCapabilityState.Evidence(true, true, true, true, "t-" + id, now), now),
                "verify with complete evidence");
    }

    public static void main(String[] args) throws Exception {
        KingResourceRegistry timeRegistry = new KingResourceRegistry();
        // Stable identity.
        check(KingResourceRegistry.idOf("fp", "xray").equals(KingResourceRegistry.idOf("fp", "xray")), "id is stable");
        check(!KingResourceRegistry.idOf("fp", "xray").equals(KingResourceRegistry.idOf("fp", "sing_box")), "id depends on core");

        String badTimeId = timeRegistry.add(vless("bad-time.example"), "xray",
                KingResourceRegistry.Kind.ONLINE, "bad-time", NOW).resourceIds.get(0);
        check(!timeRegistry.markVerified(badTimeId, FULL, -1L)
                        && !timeRegistry.recordTransientFailure(badTimeId, "timeout", -1L)
                        && !timeRegistry.startRecovery(badTimeId, -1L)
                        && !timeRegistry.recovered(badTimeId, -1L),
                "negative timestamps are rejected by verification and recovery transitions");

        String invalidTransitionId = timeRegistry.add(vless("invalid-transition-time.example"), "xray",
                KingResourceRegistry.Kind.ONLINE, "time", NOW).resourceIds.get(0);
        check(!timeRegistry.beginVerification(invalidTransitionId, -1L)
                        && !timeRegistry.degradeExpired(invalidTransitionId, -1L)
                        && !timeRegistry.isSelectable(invalidTransitionId, -1L),
                "negative time is rejected by registry state and selection APIs");

        // Invalid API arguments never create records or mutate registry metadata.
        long invalidArgumentRevision = timeRegistry.revision();
        KingResourceRegistry.AddResult nullRaw = timeRegistry.add(null, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        KingResourceRegistry.AddResult nullKind = timeRegistry.add(VLESS_A, "xray", null, "x", NOW);
        KingResourceRegistry.AddResult negativeTime = timeRegistry.add(VLESS_A, "xray",
                KingResourceRegistry.Kind.ONLINE, "x", -1L);
        check(nullRaw.status == KingResourceRegistry.AddStatus.INVALID
                        && nullKind.status == KingResourceRegistry.AddStatus.INVALID
                        && negativeTime.status == KingResourceRegistry.AddStatus.INVALID
                        && timeRegistry.revision() == invalidArgumentRevision,
                "null config, null kind and negative time are rejected without mutation");

        long beforeBadPage = timeRegistry.revision();
        check(timeRegistry.pageChecked("xray", null, 5, -1L).status
                        == KingResourceRegistry.PageStatus.CORRUPTED_CURSOR
                        && timeRegistry.revision() == beforeBadPage,
                "negative checked-pagination clock is rejected without mutation");

        // Revision counters never wrap and accidentally make stale cursors look current.
        KingResourceRegistry saturatedRevision = new KingResourceRegistry();
        java.lang.reflect.Field revisionField = KingResourceRegistry.class.getDeclaredField("revision");
        revisionField.setAccessible(true);
        revisionField.setLong(saturatedRevision, Long.MAX_VALUE);
        saturatedRevision.add(vless("revision-max.example"), "xray",
                KingResourceRegistry.Kind.ONLINE, "revision", NOW);
        check(saturatedRevision.revision() == Long.MAX_VALUE,
                "registry revision saturates instead of wrapping");

        long sourceValidationRevision = timeRegistry.revision();
        check(timeRegistry.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "\\u2003\\u00a0", NOW).status
                        == KingResourceRegistry.AddStatus.INVALID
                        && timeRegistry.revision() == sourceValidationRevision,
                "Unicode whitespace-only source id is rejected without mutation");
        String sourceId4096 = repeat("x", 4096);
        String sourceId4097 = repeat("x", 4097);
        check(timeRegistry.add(vless("source-4096.example"), "xray",
                        KingResourceRegistry.Kind.ONLINE, sourceId4096, NOW).status
                        == KingResourceRegistry.AddStatus.ADDED,
                "4096-byte source id is accepted");
        long beforeOversizedSource = timeRegistry.revision();
        check(timeRegistry.add(vless("source-4097.example"), "xray",
                        KingResourceRegistry.Kind.ONLINE, sourceId4097, NOW).status
                        == KingResourceRegistry.AddStatus.INVALID
                        && timeRegistry.revision() == beforeOversizedSource,
                "4097-byte source id is rejected atomically");
        String multibyteSourceId = repeat("\\u00e9", 2048);
        check(multibyteSourceId.getBytes(StandardCharsets.UTF_8).length == 4096
                        && timeRegistry.add(vless("source-unicode-boundary.example"), "xray",
                                KingResourceRegistry.Kind.ONLINE, multibyteSourceId, NOW).status
                                == KingResourceRegistry.AddStatus.ADDED,
                "source id limit counts UTF-8 bytes rather than UTF-16 characters");

        // Add: one resource per compatible core; invalid input creates nothing.
        KingResourceRegistry r = new KingResourceRegistry();
        KingResourceRegistry.AddResult add = r.add(VLESS_A, null, KingResourceRegistry.Kind.ONLINE, "src1", NOW);
        check(add.status == KingResourceRegistry.AddStatus.ADDED && add.resourceIds.size() == 2, "vless adds two core records");
        check(r.stats().total == 2, "two resources recorded");
        KingResourceRegistry.AddResult bad = r.add("vless://nope@a.example:443", null, KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(bad.status == KingResourceRegistry.AddStatus.INVALID && bad.resourceIds.isEmpty() && !bad.issues.isEmpty(),
                "invalid config rejected with issues");
        check(r.stats().total == 2, "invalid config creates nothing");
        KingResourceRegistry.AddResult wrongCore = r.add(VLESS_A, "wireguard", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(wrongCore.status == KingResourceRegistry.AddStatus.INVALID && wrongCore.issues.get(0).startsWith("INCOMPATIBLE_CORE"),
                "incompatible core hint rejected");
        KingResourceRegistry.AddResult oneCore = r.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(oneCore.resourceIds.size() == 1 && oneCore.resourceIds.get(0).equals(KingResourceRegistry.idOf(
                KingConfigIntelligence.analyze(VLESS_A).model.fingerprint(), "xray")), "core hint narrows to one record");

        // New resources are DISCOVERED (not yet verifying), never selectable.
        String xrayA = add.resourceIds.get(0);
        check(r.view(xrayA).state.equals("DISCOVERED"), "new resource is discovered, not pending");
        check(r.candidates("xray", 10, NOW).isEmpty(), "pending resource is not a candidate");

        // Duplicate: merged, counted, source recorded, no new record.
        KingResourceRegistry.AddResult dup = r.add(VLESS_A.replace("#A", "#renamed"), null,
                KingResourceRegistry.Kind.SCANNER, "scan-1", NOW + 1);
        check(dup.status == KingResourceRegistry.AddStatus.DUPLICATE_MERGED && dup.resourceIds.equals(add.resourceIds),
                "same server from another source merges");
        // The core-hinted add above also merged into xray, so xray has two merges and sing_box one.
        check(r.view(xrayA).duplicates == 2, "every merge into the xray record is counted");
        check(r.view(xrayA).sources.size() == 3 && r.view(xrayA).sources.contains("scanner:scan-1")
                && r.view(xrayA).sources.contains("online:src1") && r.view(xrayA).sources.contains("online:x"),
                "every distinct source recorded once");
        check(r.stats().total == 2 && r.stats().duplicates == 3, "stats total duplicates across both records");
        long duplicateRevision = r.revision();
        r.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "cursor-revision", NOW + 2);
        check(r.revision() > duplicateRevision,
                "duplicate provenance changes advance registry revision for cursor invalidation");

        // Transient failure never deletes; the resource stays and retries later.
        check(r.markVerified(xrayA, FULL, NOW), "verified with full evidence");
        check(r.candidates("xray", 10, NOW).size() == 1, "verified resource is a candidate");
        check(r.recordTransientFailure(xrayA, "timeout", NOW + 2), "transient failure recorded");
        check(r.view(xrayA) != null && r.view(xrayA).state.equals("TEMPORARILY_FAILED"), "transient keeps the record");
        check(r.view(xrayA).failures == 1 && r.view(xrayA).nextRetryAt == NOW + 2 + KingCapabilityState.retryDelayMs(1),
                "retry time from the real backoff");
        check(r.candidates("xray", 10, NOW).isEmpty(), "failed resource is not a candidate");
        check(r.startDueRecoveries(NOW + 3).isEmpty(), "nothing due before the retry time");
        List<String> due = r.startDueRecoveries(r.view(xrayA).nextRetryAt);
        check(due.equals(Arrays.asList(xrayA)) && r.view(xrayA).state.equals("RECOVERY_PENDING"), "due resource enters recovery");
        check(r.recoveryFailed(xrayA, "still down", NOW + 9), "recovery failure recorded");
        check(r.view(xrayA).state.equals("TEMPORARILY_FAILED") && r.view(xrayA).failures == 2, "failed recovery returns to temporary");
        due = r.startDueRecoveries(r.view(xrayA).nextRetryAt);
        check(r.recovered(xrayA, NOW + 20) && r.view(xrayA).state.equals("RECOVERED"), "recovery succeeds");
        check(r.view(xrayA).failures == 0, "success resets failures");
        check(r.candidates("xray", 10, NOW + 20).size() == 1, "recovered resource is selectable after its recovery time");

        // Expiry flags only; state kept; not selectable.
        long afterTtl = NOW + KingResourceRegistry.RESOURCE_TTL_MS + 1;
        long beforeExpiryRevision = r.revision();
        check(r.expire(afterTtl) == 2, "both core records expire");
        check(r.revision() == beforeExpiryRevision + 1,
                "one expiry sweep advances revision exactly once for cursor consistency");
        expectIae(() -> r.expire(-1L), "negative expiry time rejected");
        check(r.view(xrayA).expired && r.view(xrayA).state.equals("DEGRADED"), "expired VERIFIED resource degrades to DEGRADED, kept");
        check(r.candidates("xray", 10, afterTtl).isEmpty(), "expired resource is not a candidate");
        check(r.stats().expired == 2, "stats count expired");

        // Explicit invalidity: REJECTED, kept for audit, never selectable.
        KingResourceRegistry inv = new KingResourceRegistry();
        KingResourceRegistry.AddResult ia = inv.add(vless("bad.example"), "xray", KingResourceRegistry.Kind.OFFLINE, "file", NOW);
        check(inv.markInvalid(ia.resourceIds.get(0), "dead"), "invalidity recorded");
        check(inv.view(ia.resourceIds.get(0)) != null && inv.view(ia.resourceIds.get(0)).state.equals("REJECTED"),
                "rejected record kept");
        check(inv.page("xray", null, 10).resourceIds.isEmpty(), "rejected never paged");
        KingResourceRegistry.View rejectedBefore = inv.view(ia.resourceIds.get(0));
        long rejectedRevision = inv.revision();
        check(!inv.recordTransientFailure(ia.resourceIds.get(0), "late timeout", NOW + 1),
                "terminal rejected resource refuses transient failure");
        KingResourceRegistry.View rejectedAfter = inv.view(ia.resourceIds.get(0));
        check(rejectedAfter.failures == rejectedBefore.failures
                        && rejectedAfter.nextRetryAt == rejectedBefore.nextRetryAt
                        && inv.revision() == rejectedRevision,
                "refused failure leaves rejected retry metadata and revision unchanged");

        // Deadline arithmetic saturates instead of wrapping into the past near Long.MAX_VALUE.
        KingResourceRegistry boundary = new KingResourceRegistry();
        long nearMax = Long.MAX_VALUE - 100L;
        String boundaryId = boundary.add(vless("boundary.example"), "xray",
                KingResourceRegistry.Kind.ONLINE, "boundary", nearMax).resourceIds.get(0);
        KingCapabilityState.Evidence boundaryEvidence =
                new KingCapabilityState.Evidence(true, true, true, true, "boundary-test", nearMax);
        check(boundary.markVerified(boundaryId, boundaryEvidence, nearMax),
                "near-maximum timestamp can be verified");
        check(boundary.recordTransientFailure(boundaryId, "timeout", nearMax),
                "near-maximum transient failure is recorded");
        check(boundary.view(boundaryId).nextRetryAt == Long.MAX_VALUE,
                "retry deadline saturates rather than overflowing");

        // Pagination: selectable first, stable cursors, no duplicates across pages.
        KingResourceRegistry p = new KingResourceRegistry();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            ids.add(p.add(vless(host(i)), "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW).resourceIds.get(0));
        }
        verify(p, ids.get(3), NOW);
        verify(p, ids.get(1), NOW);
        KingResourceRegistry.Page first = p.page("xray", null, 2);
        check(first.resourceIds.size() == 2 && first.nextCursor != null, "first page full with cursor");
        check(first.resourceIds.contains(ids.get(3)) && first.resourceIds.contains(ids.get(1)),
                "verified resources come first");
        List<String> all = new ArrayList<>(first.resourceIds);
        KingResourceRegistry.Page second = p.page("xray", first.nextCursor, 2);
        all.addAll(second.resourceIds);
        KingResourceRegistry.Page third = p.page("xray", second.nextCursor, 2);
        all.addAll(third.resourceIds);
        check(third.nextCursor == null && all.size() == 5, "all five paged, last page has no cursor");
        check(new java.util.HashSet<>(all).size() == 5, "no duplicates across pages");
        expectIae(() -> p.page("xray", null, 0), "page limit zero rejected");
        expectIae(() -> p.page("xray", null, 501), "page limit above 500 rejected");

        // Stats computed from the registry.
        KingResourceRegistry.Stats st = p.stats();
        // Five configs were added with the xray core hint, so five records; two were verified.
        check(st.total == 5 && st.verified == 2 && st.unverified == 3, "stats match the registry contents");
        check(st.byCore.get("xray") == 5 && st.byCore.get("sing_box") == null, "per-core counts follow the core hint");
        check(st.byProtocol.get("VLESS") == 5 && st.byKind.get("ONLINE") == 5, "per-protocol and per-kind counts");

        boolean nullLoadRejected = false;
        try { KingResourceRegistry.load(null, new int[1]); }
        catch (IOException expected) { nullLoadRejected = true; }
        check(nullLoadRejected, "null registry file is rejected as an IO error");
        boolean missingCounterRejected = false;
        try { KingResourceRegistry.parse("KING-RESOURCES v1", null); }
        catch (IllegalArgumentException expected) { missingCounterRejected = true; }
        check(missingCounterRejected, "parse requires a valid skipped counter");

        // Persistence is deterministic regardless of insertion order.
        KingResourceRegistry orderA = new KingResourceRegistry();
        KingResourceRegistry orderB = new KingResourceRegistry();
        orderA.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "stable", NOW);
        orderA.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "stable", NOW);
        orderB.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "stable", NOW);
        orderB.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "stable", NOW);
        check(orderA.serialize().equals(orderB.serialize()),
                "registry serialization is stable across insertion order");

        // Provenance identifiers are optional, but an explicitly blank identity is never meaningful.
        KingResourceRegistry provenanceValidation = new KingResourceRegistry();
        KingResourceRegistry.AddResult blankProvenance = provenanceValidation.add(
                VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "   ", NOW);
        check(blankProvenance.status == KingResourceRegistry.AddStatus.INVALID
                        && blankProvenance.issues.contains("SOURCE_ID_EMPTY")
                        && provenanceValidation.stats().total == 0,
                "blank source identity is rejected without creating a resource");
        KingResourceRegistry.AddResult absentProvenance = provenanceValidation.add(
                VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, null, NOW);
        check(absentProvenance.status == KingResourceRegistry.AddStatus.ADDED
                        && provenanceValidation.view(absentProvenance.resourceIds.get(0)).sources.contains("online"),
                "an absent source identity remains supported");

        // Persistence: round trip, restart downgrades VERIFIED, failures survive, corruption is counted.
        File file = new File(System.getProperty("java.io.tmpdir"), "king_resources_" + System.nanoTime() + ".txt");
        KingResourceRegistry persist = new KingResourceRegistry();
        KingResourceRegistry.AddResult pa = persist.add(VLESS_A, "xray", KingResourceRegistry.Kind.PERSONAL, "me", NOW);
        KingResourceRegistry.AddResult pb = persist.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "feed", NOW);
        String va = pa.resourceIds.get(0);
        String vb = pb.resourceIds.get(0);
        verify(persist, va, NOW);
        check(persist.beginVerification(vb, NOW), "verification starts for the failing resource");
        persist.recordTransientFailure(vb, "down", NOW);
        persist.save(file);
        check(!new File(file.getPath() + ".tmp").exists(), "no temp file after save");
        int[] skipped = new int[1];
        KingResourceRegistry back = KingResourceRegistry.load(file, skipped);
        check(skipped[0] == 0 && back.stats().total == 2, "round trip restores both records");
        check(back.view(va).state.equals("PENDING_VERIFICATION"), "verified is not restored as verified");
        check(back.view(va).events.contains("reverify-after-restart"), "restart downgrade is logged");
        check(back.view(vb).state.equals("TEMPORARILY_FAILED") && back.view(vb).failures == 1, "temporary failure restored");
        check(back.view(va).sources.contains("personal:me") && back.view(vb).sources.contains("online:feed"),
                "sources restored");
        check(back.stats().byKind.get("PERSONAL") == 1 && back.stats().byKind.get("ONLINE") == 1,
                "resource kinds survive persistence round trip");
        check(back.candidates("xray", 10, NOW).isEmpty(), "restored resources are not selectable until revalidated");
        check(back.add(VLESS_A, "xray", KingResourceRegistry.Kind.PERSONAL, "me", NOW).status == KingResourceRegistry.AddStatus.DUPLICATE_MERGED,
                "restored registry still deduplicates");
        check(back.view(va).expired == false && back.view(va).state.equals("PENDING_VERIFICATION"), "still pending after restart");

        Writer w = new FileWriter(file, true);
        w.write("garbage line\n");
        w.close();
        int[] skipped2 = new int[1];
        KingResourceRegistry damaged = KingResourceRegistry.load(file, skipped2);
        check(skipped2[0] == 1 && damaged.stats().total == 2, "one damaged line skipped and counted");
        File malformedUtf8 = new File(System.getProperty("java.io.tmpdir"), "king_resources_utf8_" + System.nanoTime() + ".txt");
        try (FileOutputStream badBytes = new FileOutputStream(malformedUtf8)) {
            badBytes.write("KING-RESOURCES v1\n".getBytes(StandardCharsets.UTF_8));
            badBytes.write(0xC3);
            badBytes.write(0x28);
        }
        int[] utf8Skipped = new int[1];
        boolean malformedRejected = false;
        try { KingResourceRegistry.load(malformedUtf8, utf8Skipped); }
        catch (IOException expected) { malformedRejected = true; }
        check(malformedRejected, "malformed UTF-8 registry is rejected instead of replacement-decoded");
        malformedUtf8.delete();

        File notRegistry = new File(System.getProperty("java.io.tmpdir"), "king_resources_bad_" + System.nanoTime() + ".txt");
        try (Writer nw = new FileWriter(notRegistry)) {
            nw.write("this is not a registry\n");
        }
        int[] skipped3 = new int[1];
        KingResourceRegistry fresh = KingResourceRegistry.load(notRegistry, skipped3);
        check(fresh.stats().total == 0 && !notRegistry.exists(), "unknown format moved aside");
        File aside = new File(notRegistry.getPath() + ".corrupt");
        check(aside.exists(), "corrupt file kept as .corrupt for recovery");
        aside.delete();
        file.delete();
        new File(file.getPath() + ".tmp").delete();

        // Import merges without overwriting existing records.
        File export = new File(System.getProperty("java.io.tmpdir"), "king_resources_export_" + System.nanoTime() + ".txt");
        KingResourceRegistry source = new KingResourceRegistry();
        source.add(VLESS_B, "xray", KingResourceRegistry.Kind.OFFLINE, "usb", NOW);
        source.add(vless("new.example"), "xray", KingResourceRegistry.Kind.OFFLINE, "usb", NOW);
        source.save(export);
        KingResourceRegistry target = new KingResourceRegistry();
        target.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "feed", NOW);
        int added = target.importFrom(export);
        check(added == 1 && target.stats().total == 2, "import adds only the one new record");
        check(target.view(vb = KingResourceRegistry.idOf(KingConfigIntelligence.analyze(VLESS_B).model.fingerprint(), "xray")).duplicates == 1,
                "overlap counted as duplicate on import");
        check(target.view(vb).sources.contains("offline:usb")
                        && target.view(vb).sources.contains("online:feed")
                        && target.stats().byKind.get("OFFLINE") == 2
                        && target.stats().byKind.get("ONLINE") == 1,
                "import merges source and kind provenance without overwriting existing resource");

        // Import event merging is bounded exactly like live event recording.
        File eventExport = new File(System.getProperty("java.io.tmpdir"),
                "king_resources_event_export_" + System.nanoTime() + ".txt");
        KingResourceRegistry eventSource = new KingResourceRegistry();
        for (int i = 0; i < KingResourceRegistry.MAX_EVENTS + 7; i++) {
            eventSource.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "event-source", NOW + i);
        }
        eventSource.save(eventExport);
        KingResourceRegistry eventTarget = new KingResourceRegistry();
        for (int i = 0; i < KingResourceRegistry.MAX_EVENTS + 5; i++) {
            eventTarget.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "event-target", NOW + i);
        }
        eventTarget.importFrom(eventExport);
        String eventResourceId = KingResourceRegistry.idOf(
                KingConfigIntelligence.analyze(VLESS_A).model.fingerprint(), "xray");
        check(eventTarget.view(eventResourceId).events.size() == KingResourceRegistry.MAX_EVENTS
                        && "import-merged".equals(eventTarget.view(eventResourceId).events.get(
                                KingResourceRegistry.MAX_EVENTS - 1)),
                "import merges retain only the newest bounded event history");
        File eventRoundTrip = new File(System.getProperty("java.io.tmpdir"),
                "king_resources_event_roundtrip_" + System.nanoTime() + ".txt");
        eventTarget.save(eventRoundTrip);
        int[] eventSkipped = new int[1];
        KingResourceRegistry eventRestored = KingResourceRegistry.load(eventRoundTrip, eventSkipped);
        check(eventSkipped[0] == 0 && eventRestored.stats().total == 1
                        && eventRestored.view(eventResourceId).events.size() == KingResourceRegistry.MAX_EVENTS,
                "bounded imported event history remains persistable and reloadable");
        eventExport.delete();
        eventRoundTrip.delete();

        // Import capacity is preflighted: failure cannot partially merge provenance or add records.
        File atomicExport = new File(System.getProperty("java.io.tmpdir"), "king_resources_atomic_export_" + System.nanoTime() + ".txt");
        KingResourceRegistry importSource = new KingResourceRegistry();
        importSource.add(VLESS_B, "xray", KingResourceRegistry.Kind.OFFLINE, "atomic-usb", NOW);
        importSource.add(vless("atomic-import-new.example"), "xray", KingResourceRegistry.Kind.OFFLINE, "atomic-usb", NOW);
        importSource.save(atomicExport);
        KingResourceRegistry importTarget = new KingResourceRegistry();
        importTarget.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "existing-feed", NOW);
        for (int i = 0; i < KingResourceRegistry.MAX_RESOURCES - 1; i++) {
            importTarget.add(vless("import-fill" + i + ".example"), "xray", KingResourceRegistry.Kind.ONLINE, "fill", NOW);
        }
        int[] beforeImportKinds = { importTarget.stats().byKind.get("ONLINE"), importTarget.stats().byKind.get("OFFLINE") == null ? 0 : importTarget.stats().byKind.get("OFFLINE") };
        String overlappingId = KingResourceRegistry.idOf(KingConfigIntelligence.analyze(VLESS_B).model.fingerprint(), "xray");
        int beforeImportDuplicates = importTarget.view(overlappingId).duplicates;
        boolean importRefused = false;
        try { importTarget.importFrom(atomicExport); } catch (IOException expected) { importRefused = true; }
        check(importRefused && importTarget.stats().total == KingResourceRegistry.MAX_RESOURCES
                        && importTarget.view(overlappingId).duplicates == beforeImportDuplicates
                        && importTarget.stats().byKind.get("OFFLINE") == null,
                "capacity failure refuses entire import without partial provenance merge");

        // A syntactically readable but partially corrupt export must not be silently half-imported.
        File partialCorruptExport = new File(System.getProperty("java.io.tmpdir"),
                "king_resources_partial_corrupt_" + System.nanoTime() + ".txt");
        try (Writer partial = new FileWriter(partialCorruptExport)) {
            partial.write(importSource.serialize());
            partial.write("corrupt-record\n");
        }
        KingResourceRegistry partialImportTarget = new KingResourceRegistry();
        long partialRevision = partialImportTarget.revision();
        boolean partialImportRefused = false;
        try { partialImportTarget.importFrom(partialCorruptExport); }
        catch (IOException expected) { partialImportRefused = true; }
        check(partialImportRefused && partialImportTarget.stats().total == 0
                        && partialImportTarget.revision() == partialRevision,
                "partially corrupt import is rejected without adding valid prefix records");
        partialCorruptExport.delete();

        // Empty interior records are corruption too; only serialize()'s single final newline is valid.
        File blankRecordExport = new File(System.getProperty("java.io.tmpdir"),
                "king_resources_blank_record_" + System.nanoTime() + ".txt");
        try (Writer blank = new FileWriter(blankRecordExport)) {
            blank.write(importSource.serialize());
            blank.write("\n");
        }
        KingResourceRegistry blankImportTarget = new KingResourceRegistry();
        long blankRevision = blankImportTarget.revision();
        boolean blankImportRefused = false;
        try { blankImportTarget.importFrom(blankRecordExport); }
        catch (IOException expected) { blankImportRefused = true; }
        check(blankImportRefused && blankImportTarget.stats().total == 0
                        && blankImportTarget.revision() == blankRevision,
                "blank interior persistence record is rejected atomically");
        blankRecordExport.delete();
        atomicExport.delete();
        export.delete();

        // Memory limit: full registry refuses; a rejected record makes room.
        KingResourceRegistry big = new KingResourceRegistry();
        for (int i = 0; i < KingResourceRegistry.MAX_RESOURCES / 2; i++) {
            big.add(vless("host" + i + ".example"), null, KingResourceRegistry.Kind.ONLINE, "bulk", NOW);
        }
        check(big.stats().total == KingResourceRegistry.MAX_RESOURCES, "registry filled to its limit");
        KingResourceRegistry.AddResult full = big.add(vless("extra.example"), null, KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(full.status == KingResourceRegistry.AddStatus.FULL, "full registry refuses without deleting good records");
        check(big.stats().total == KingResourceRegistry.MAX_RESOURCES, "nothing deleted when full");
        String victim = big.add(vless("host0.example"), "xray", KingResourceRegistry.Kind.ONLINE, "bulk", NOW).resourceIds.get(0);
        check(big.markInvalid(victim, "gone"), "mark one record invalid");
        KingResourceRegistry.AddResult room = big.add(vless("extra.example"), "xray", KingResourceRegistry.Kind.ONLINE, "x", NOW);
        check(room.status == KingResourceRegistry.AddStatus.ADDED && big.view(victim) == null,
                "rejected record makes room and is evicted");

        // Multi-core add is atomic when only one rejected slot can be reclaimed.
        KingResourceRegistry atomic = new KingResourceRegistry();
        for (int i = 0; i < KingResourceRegistry.MAX_RESOURCES / 2; i++) {
            atomic.add(vless("atomic" + i + ".example"), null, KingResourceRegistry.Kind.ONLINE, "bulk", NOW);
        }
        String rejectedAtomic = atomic.add(vless("atomic0.example"), "xray",
                KingResourceRegistry.Kind.ONLINE, "bulk", NOW).resourceIds.get(0);
        check(atomic.markInvalid(rejectedAtomic, "replaceable"), "atomic test marks one record rejected");
        KingResourceRegistry.AddResult refusedPair = atomic.add(vless("atomic-extra.example"), null,
                KingResourceRegistry.Kind.ONLINE, "new", NOW);
        check(refusedPair.status == KingResourceRegistry.AddStatus.FULL
                        && refusedPair.resourceIds.isEmpty() && atomic.stats().total == KingResourceRegistry.MAX_RESOURCES,
                "multi-core add refuses atomically when capacity exists for only one core");
        check(atomic.view(rejectedAtomic) != null && atomic.view(rejectedAtomic).state.equals("REJECTED")
                        && atomic.view(KingResourceRegistry.idOf(
                                KingConfigIntelligence.analyze(vless("atomic-extra.example")).model.fingerprint(), "xray")) == null
                        && atomic.view(KingResourceRegistry.idOf(
                                KingConfigIntelligence.analyze(vless("atomic-extra.example")).model.fingerprint(), "sing_box")) == null,
                "atomic refusal preserves rejected record and adds no partial core records");

        // Concurrency: many threads, one configuration, exact counts.
        final KingResourceRegistry shared = new KingResourceRegistry();
        List<Thread> threads = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            Thread th = new Thread(new Runnable() {
                @Override
                public void run() {
                    for (int i = 0; i < 50; i++) {
                        shared.add(VLESS_A, null, KingResourceRegistry.Kind.ONLINE, "t", NOW);
                    }
                }
            });
            threads.add(th);
            th.start();
        }
        for (Thread th : threads) {
            try {
                th.join();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
        check(shared.stats().total == 2, "concurrent adds create exactly two records");
        check(shared.stats().duplicates == 399 * 2, "concurrent duplicates counted exactly");

        // Evidence isolation and failover integration.
        KingResourceRegistry world = new KingResourceRegistry();
        KingResourceRegistry.AddResult wa = world.add(VLESS_A, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        KingResourceRegistry.AddResult wb = world.add(VLESS_B, "xray", KingResourceRegistry.Kind.ONLINE, "s", NOW);
        verify(world, wa.resourceIds.get(0), NOW);
        verify(world, wb.resourceIds.get(0), NOW);
        KingEvidenceRepository ev = new KingEvidenceRepository();
        ev.record(new KingTransportMeasurement(VLESS_A, "xray", "run-a", NOW, KingTransportMeasurement.Failure.NONE,
                10.0, 1024L * 1024L, 1_000_000_000L, 1, 0, true, false, true, true, Boolean.TRUE, Boolean.TRUE));
        check(ev.window(VLESS_B, "xray", NOW).isEmpty(), "evidence for config A never applies to config B");
        List<KingFailoverPlanner.Candidate> cands = world.candidates("xray", 10, NOW);
        check(cands.size() == 2, "both verified resources are candidates");
        KingFailoverPlanner.Candidate primary = cands.get(0);
        KingFailoverPlanner.Candidate other = cands.get(1);
        Map<String, KingCapabilityRanking.Entry> evidence = KingEvidenceEvaluator.toSelectionEvidence(ev, NOW, cands);
        check(evidence.size() == 1 && evidence.containsKey(KingFailoverSelection.keyOf(primary == null ? other : (primary.config.equals(VLESS_A) ? primary : other))),
                "evidence entry only for the config that has runs");
        List<KingFailoverPlanner.Candidate> chosen = KingFailoverSelection.select(
                cands.get(0), Arrays.asList(cands.get(1)), evidence);
        check(chosen.size() == 2, "failover keeps both verified candidates");
        check(chosen.get(0).config.equals(VLESS_A), "candidate with real evidence is tried first");

        System.out.println("KingResourceRegistryCheck OK: " + checks + " checks");
    }
}
