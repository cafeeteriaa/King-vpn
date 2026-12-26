package com.kingvpn.king_vpn;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** Cursor integrity for the checked registry pagination: every failure mode, plus snapshot and anchor cases. */
public final class KingCursorIntegrityCheck {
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

    private static String vless(String host) {
        return "vless://" + UUID + "@" + host + ":443?security=tls#n";
    }

    private static String add(KingResourceRegistry r, String host) {
        KingResourceRegistry.AddResult a = r.add(vless(host), "xray", KingResourceRegistry.Kind.ONLINE, "src", NOW);
        check(a.status == KingResourceRegistry.AddStatus.ADDED && a.resourceIds.size() == 1, "add resource " + host);
        return a.resourceIds.get(0);
    }

    private static void verified(KingResourceRegistry r, String id) {
        check(r.markVerified(id, FULL, NOW), "verify " + id);
    }

    private static void assertFailed(KingResourceRegistry.CursorPage p, KingResourceRegistry.PageStatus want, String name) {
        check(p.status == want, name + " (got " + p.status + ")");
        check(p.resourceIds.isEmpty(), name + " returns no resources");
        check(p.nextCursor == null, name + " returns no cursor");
    }

    private static void assertSafeToken(String token, String name) {
        check(token != null && token.indexOf('.') > 0, name + " is a signed token");
        check(!token.startsWith("r-"), name + " is not a raw resource id");
    }

    public static void main(String[] args) {
        // Listing with ranking: verified resources first, then the rest.
        KingResourceRegistry r = new KingResourceRegistry();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 7; i++) ids.add(add(r, "h" + i + ".example"));
        verified(r, ids.get(4));
        verified(r, ids.get(1));

        // Full traversal: signed cursors, no duplicates, complete coverage, cursor end is null.
        KingResourceRegistry.CursorPage p1 = r.pageChecked("xray", null, 3, NOW);
        check(p1.status == KingResourceRegistry.PageStatus.OK && p1.resourceIds.size() == 3, "first page OK with 3");
        check(p1.reason == null && !p1.snapshotChanged, "first page has no reason and no snapshot change");
        assertSafeToken(p1.nextCursor, "first page cursor");
        List<String> all = new ArrayList<>(p1.resourceIds);
        String cur = p1.nextCursor;
        Set<String> cursors = new HashSet<>();
        int pages = 1;
        while (cur != null) {
            check(cursors.add(cur), "every cursor is distinct");
            KingResourceRegistry.CursorPage p = r.pageChecked("xray", cur, 3, NOW);
            check(p.status == KingResourceRegistry.PageStatus.OK, "chained page OK");
            check(!p.snapshotChanged, "unchanged registry reports no snapshot change");
            all.addAll(p.resourceIds);
            cur = p.nextCursor;
            pages++;
            check(pages < 10, "traversal terminates");
        }
        check(all.size() == 7 && new HashSet<>(all).size() == 7, "all seven resources, no duplicates");
        check(new HashSet<>(all.subList(0, 2)).equals(new HashSet<>(java.util.Arrays.asList(ids.get(4), ids.get(1)))),
                "verified resources lead, in either order (ties break on id)");

        // Empty listing: valid, empty, no cursor.
        KingResourceRegistry.CursorPage empty = r.pageChecked("sing_box", null, 5, NOW);
        check(empty.status == KingResourceRegistry.PageStatus.OK && empty.resourceIds.isEmpty() && empty.nextCursor == null,
                "empty listing is OK and empty");

        // Invalid page size is a status, not an exception.
        assertFailed(r.pageChecked("xray", null, 0, NOW), KingResourceRegistry.PageStatus.INVALID_PAGE_SIZE, "size 0");
        assertFailed(r.pageChecked("xray", null, 501, NOW), KingResourceRegistry.PageStatus.INVALID_PAGE_SIZE, "size 501");
        check(r.pageChecked("xray", null, 500, NOW).status == KingResourceRegistry.PageStatus.OK, "size 500 accepted");

        // A valid cursor issued for one registry instance is for that instance.
        KingResourceRegistry.CursorPage valid = r.pageChecked("xray", null, 2, NOW);
        String token = valid.nextCursor;

        // Unknown: a cursor issued by a different codec (another process or registry) is not ours.
        KingResourceRegistry other = new KingResourceRegistry();
        for (int i = 0; i < 4; i++) add(other, "o" + i + ".example");
        String foreign = other.pageChecked("xray", null, 2, NOW).nextCursor;
        assertFailed(r.pageChecked("xray", foreign, 2, NOW), KingResourceRegistry.PageStatus.UNKNOWN_CURSOR,
                "foreign cursor is unknown");

        // Corrupted: structurally broken input.
        assertFailed(r.pageChecked("xray", "", 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "empty cursor");
        assertFailed(r.pageChecked("xray", "abc", 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "no separator");
        assertFailed(r.pageChecked("xray", "zz.zz", 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "non hex");
        assertFailed(r.pageChecked("xray", "0.0", 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "odd hex payload");
        assertFailed(r.pageChecked("xray", token.substring(0, token.length() - 1), 2, NOW),
                KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "truncated odd hex");
        assertFailed(r.pageChecked("xray", "r-" + ids.get(0), 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR,
                "raw resource id is not a cursor");
        StringBuilder tooLong = new StringBuilder(token);
        while (tooLong.length() <= KingCursorCodec.MAX_TOKEN_CHARS) tooLong.append('a');
        assertFailed(r.pageChecked("xray", tooLong.toString(), 2, NOW), KingResourceRegistry.PageStatus.CORRUPTED_CURSOR,
                "oversized cursor");

        // Tampered: well formed, but the signature does not match.
        int dot = token.indexOf('.');
        char t = token.charAt(token.length() - 1);
        String tagFlip = token.substring(0, token.length() - 1) + (t == '0' ? '1' : '0');
        assertFailed(r.pageChecked("xray", tagFlip, 2, NOW), KingResourceRegistry.PageStatus.TAMPERED_CURSOR, "flipped tag");
        char p = token.charAt(dot - 1);
        String payloadFlip = token.substring(0, dot - 1) + (p == '0' ? '1' : '0') + token.substring(dot);
        assertFailed(r.pageChecked("xray", payloadFlip, 2, NOW), KingResourceRegistry.PageStatus.TAMPERED_CURSOR,
                "flipped payload");

        // Expired: valid until exactly TTL, expired after.
        assertFailed(r.pageChecked("xray", token, 2, NOW + KingCursorCodec.TTL_MS + 1),
                KingResourceRegistry.PageStatus.EXPIRED_CURSOR, "expired cursor");
        check(r.pageChecked("xray", token, 2, NOW + KingCursorCodec.TTL_MS).status == KingResourceRegistry.PageStatus.OK,
                "cursor valid at exactly the TTL");

        assertFailed(r.pageChecked("xray", token, 2, -1L),
                KingResourceRegistry.PageStatus.CORRUPTED_CURSOR, "negative verification clock rejected");

        // Authenticated but malformed payloads must not exploit signed numeric overflow or future timestamps.
        KingCursorCodec codec = new KingCursorCodec(new SecureRandom());
        String future = codec.issue("registry", "xray", 1L, "r-000000000000000000000001", NOW + 1L);
        check(codec.verify(future, "registry", "xray", NOW).status == KingCursorCodec.Status.CORRUPTED,
                "future-issued cursor is rejected");
        // Registry mismatch: wrong core for the same registry, and another registry sharing the same codec key.
        assertFailed(r.pageChecked("sing_box", token, 2, NOW), KingResourceRegistry.PageStatus.REGISTRY_MISMATCH,
                "cursor used on another core");
        KingCursorCodec shared = new KingCursorCodec(new SecureRandom());
        KingResourceRegistry s1 = new KingResourceRegistry(shared);
        KingResourceRegistry s2 = new KingResourceRegistry(shared);
        for (int i = 0; i < 3; i++) {
            add(s1, "s" + i + ".example");
            add(s2, "t" + i + ".example");
        }
        String s1Cursor = s1.pageChecked("xray", null, 1, NOW).nextCursor;
        check(s1Cursor != null, "shared-codec cursor exists");
        assertFailed(s2.pageChecked("xray", s1Cursor, 1, NOW), KingResourceRegistry.PageStatus.REGISTRY_MISMATCH,
                "cursor from another registry instance is a mismatch");

        // Snapshot change: a change after issue resumes after the anchor, reports it, and never repeats a resource.
        KingResourceRegistry snap = new KingResourceRegistry();
        List<String> snapIds = new ArrayList<>();
        for (int i = 0; i < 4; i++) snapIds.add(add(snap, "n" + i + ".example"));
        KingResourceRegistry.CursorPage first = snap.pageChecked("xray", null, 2, NOW);
        long rev = snap.revision();
        add(snap, "n-extra.example");
        check(snap.revision() > rev, "adding a resource advances the revision");
        KingResourceRegistry.CursorPage afterChange = snap.pageChecked("xray", first.nextCursor, 2, NOW);
        check(afterChange.status == KingResourceRegistry.PageStatus.OK, "cursor survives a snapshot change");
        check(afterChange.snapshotChanged, "snapshot change is reported");
        for (String id : afterChange.resourceIds) {
            check(!first.resourceIds.contains(id), "no resource repeats across the change");
        }

        // Anchor gone: the resume resource is no longer listed.
        KingResourceRegistry gone = new KingResourceRegistry();
        List<String> goneIds = new ArrayList<>();
        for (int i = 0; i < 3; i++) goneIds.add(add(gone, "g" + i + ".example"));
        KingResourceRegistry.CursorPage gp = gone.pageChecked("xray", null, 1, NOW);
        String anchorId = gp.resourceIds.get(0);
        check(gone.markInvalid(anchorId, "dead"), "anchor becomes invalid");
        assertFailed(gone.pageChecked("xray", gp.nextCursor, 1, NOW), KingResourceRegistry.PageStatus.ANCHOR_GONE,
                "anchor removed from listing");

        // Old raw-id API no longer restarts silently on an unknown cursor.
        boolean refused = false;
        try {
            r.page("xray", "r-not-a-real-id", 2);
        } catch (IllegalArgumentException expected) {
            refused = true;
        }
        check(refused, "raw page() refuses an unknown cursor instead of restarting");

        // Concurrency: checked pagination and mutations run together without errors or undefined statuses.
        KingResourceRegistry conc = new KingResourceRegistry();
        for (int i = 0; i < 20; i++) add(conc, "c" + i + ".example");
        final KingResourceRegistry shared2 = conc;
        final AtomicInteger bad = new AtomicInteger();
        Thread writer = new Thread(() -> {
            for (int i = 0; i < 30; i++) add(shared2, "w" + i + ".example");
        });
        Thread[] readers = new Thread[3];
        for (int i = 0; i < readers.length; i++) {
            readers[i] = new Thread(() -> {
                for (int k = 0; k < 40; k++) {
                    KingResourceRegistry.CursorPage cp = shared2.pageChecked("xray", null, 5, NOW);
                    if (cp.status != KingResourceRegistry.PageStatus.OK) bad.incrementAndGet();
                    String c = cp.nextCursor;
                    int hops = 0;
                    while (c != null && hops++ < 50) {
                        KingResourceRegistry.CursorPage nx = shared2.pageChecked("xray", c, 5, NOW);
                        if (nx.status != KingResourceRegistry.PageStatus.OK && nx.status != KingResourceRegistry.PageStatus.ANCHOR_GONE) {
                            bad.incrementAndGet();
                        }
                        c = nx.nextCursor;
                    }
                }
            });
        }
        writer.start();
        for (Thread th : readers) th.start();
        try {
            writer.join();
            for (Thread th : readers) th.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            check(false, "threads joined");
        }
        check(bad.get() == 0, "concurrent pagination produces only defined statuses");

        System.out.println("KingCursorIntegrityCheck OK: " + checks + " checks");
    }
}
