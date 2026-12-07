package com.kingvpn.king_vpn;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Keyed recovery checkpoint: authenticated round trip, wrong or missing key, tampering (body and MAC line), v1 to v2
 * migration refusal, key unavailable at open and during save, key length and label hygiene.
 */
public final class KingCheckpointMacCheck {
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

    private static String uri(String host) {
        return "vless://" + UUID + "@" + host + ".example:443?security=tls#n";
    }

    private static String tempFailed(KingResourceRegistry r, String host) {
        String id = r.add(uri(host), "xray", KingResourceRegistry.Kind.ONLINE, "file", NOW).resourceIds.get(0);
        check(r.markVerified(id, FULL, NOW), "fixture verified");
        check(r.recordTransientFailure(id, "T", NOW), "fixture transient failure");
        return id;
    }

    private static byte[] key(int seed) {
        byte[] k = new byte[32];
        for (int i = 0; i < k.length; i++) k[i] = (byte) (seed * 31 + i);
        return k;
    }

    private static String read(File f) throws Exception {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    private static void write(File f, String s) throws Exception {
        Files.write(f.toPath(), s.getBytes(StandardCharsets.UTF_8));
    }

    /** Test double for a key source that can become unavailable. */
    private static final class Toggle implements KingCheckpointMac {
        private final KingCheckpointMac inner;
        boolean down = false;

        Toggle(KingCheckpointMac inner) {
            this.inner = inner;
        }

        @Override
        public String tag(String text) throws KingStorageException {
            if (down) throw new KingStorageException("key unavailable");
            return inner.tag(text);
        }
    }

    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("king_mac_check").toFile();
        KingCheckpointMac good = new KingHmacCheckpointMac(key(1));

        // 1. Authenticated round trip with the same key restores the item.
        File chk = new File(dir, "ok.chk");
        KingResourceRegistry r = new KingResourceRegistry();
        KingRecoveryQueue q1 = new KingRecoveryQueue(r, chk, 3, good);
        check(!q1.checkpointRefused(), "fresh keyed queue is not refused");
        String id = tempFailed(r, "a");
        check(q1.enqueue(id, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "enqueue ENQUEUED");
        check(chk.exists(), "checkpoint written");
        String written = read(chk);
        check(written.contains("\nMAC\t"), "keyed checkpoint carries a MAC line");
        KingRecoveryQueue q2 = new KingRecoveryQueue(r, chk, 3, good);
        check(!q2.checkpointRefused(), "same key reloads the checkpoint");
        check(q2.size() == 1 && q2.get(id) != null, "item restored after restart");

        // 2. Wrong key and unkeyed reader are refused, never read.
        check(new KingRecoveryQueue(r, chk, 3, new KingHmacCheckpointMac(key(2))).checkpointRefused(),
                "wrong key refused");
        check(new KingRecoveryQueue(r, chk, 3).checkpointRefused(),
                "unkeyed reader refused on authenticated file");

        // 3. Tampering: flipped MAC character, edited attempts field (budget reset attempt), removed MAC line.
        int macAt = written.length() - 2;
        char flipped = written.charAt(macAt) == '0' ? '1' : '0';
        write(chk, written.substring(0, macAt) + flipped + written.substring(macAt + 1));
        check(new KingRecoveryQueue(r, chk, 3, good).checkpointRefused(), "flipped MAC refused");

        int cut = written.lastIndexOf("\nMAC\t");
        String body = written.substring(0, cut + 1);
        String[] lines = body.split("\n", -1);
        check(lines.length > 2, "fixture has an item line");
        String[] fields = lines[1].split("\t", -1);
        check(fields.length == 5, "item line has five fields");
        fields[2] = String.valueOf(Integer.parseInt(fields[2]) + 1);
        lines[1] = String.join("\t", fields);
        String editedBody = String.join("\n", lines);
        check(!editedBody.equals(body), "attempts edit changed the body");
        write(chk, editedBody + written.substring(cut + 1));
        check(new KingRecoveryQueue(r, chk, 3, good).checkpointRefused(), "edited attempts refused");

        write(chk, body);
        check(new KingRecoveryQueue(r, chk, 3, good).checkpointRefused(), "checkpoint without MAC refused");

        // 4. A v1 (unkeyed) checkpoint is never silently migrated by a keyed queue.
        File v1 = new File(dir, "v1.chk");
        KingResourceRegistry r4 = new KingResourceRegistry();
        KingRecoveryQueue plain = new KingRecoveryQueue(r4, v1, 3);
        String id4 = tempFailed(r4, "b");
        check(plain.enqueue(id4, NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "unkeyed enqueue");
        check(!read(v1).contains("\nMAC\t"), "unkeyed checkpoint has no MAC line");
        KingRecoveryQueue migrated = new KingRecoveryQueue(r4, v1, 3, good);
        check(migrated.checkpointRefused(), "v1 checkpoint refused by keyed queue");
        check(migrated.size() == 0, "nothing restored from v1");

        // 5. Key unavailable at open: refused, nothing restored, existing file untouched.
        File down = new File(dir, "down.chk");
        write(down, written.substring(0, written.length()));
        String authentic = read(down);
        Toggle offline = new Toggle(good);
        offline.down = true;
        KingResourceRegistry r5 = new KingResourceRegistry();
        KingRecoveryQueue qd = new KingRecoveryQueue(r5, down, 3, offline);
        check(qd.checkpointRefused(), "unavailable key refuses the keyed queue");
        check(qd.size() == 0, "nothing restored without a key");
        check(qd.enqueue(tempFailed(r5, "c"), NOW) == KingRecoveryQueue.EnqueueStatus.CHECKPOINT_REFUSED,
                "enqueue refused without key");
        check(read(down).equals(authentic), "refused file is not rewritten");

        // 6. Key fails during a save: save failure is reported and the stored file is not replaced.
        File mid = new File(dir, "mid.chk");
        KingResourceRegistry r6 = new KingResourceRegistry();
        Toggle flaky = new Toggle(good);
        KingRecoveryQueue qm = new KingRecoveryQueue(r6, mid, 3, flaky);
        check(qm.enqueue(tempFailed(r6, "d"), NOW) == KingRecoveryQueue.EnqueueStatus.ENQUEUED, "enqueue with key");
        String before = read(mid);
        flaky.down = true;
        qm.enqueue(tempFailed(r6, "e"), NOW);
        check(qm.checkpointFailed(), "save failure is reported");
        check(read(mid).equals(before), "file unchanged after a failed save");
        check(!new File(mid.getParentFile(), mid.getName() + ".tmp").exists(), "no temp file left behind");

        // 7. Key length and label hygiene.
        boolean shortMac = false;
        try {
            new KingHmacCheckpointMac(new byte[31]);
        } catch (IllegalArgumentException e) {
            shortMac = true;
        }
        check(shortMac, "31-byte MAC key rejected");
        boolean shortQueue = false;
        try {
            new KingRecoveryQueue(new KingResourceRegistry(), null, 3, new byte[31]);
        } catch (IllegalArgumentException e) {
            shortQueue = true;
        }
        check(shortQueue, "31-byte byte[] key rejected by queue");
        String keyHex = KingCursorCodec.hex(key(1));
        check(!good.label().contains(keyHex.substring(0, 16)), "label carries no key material");

        // 8. Byte-key path and the explicit MAC object produce the same tag.
        check(KingRecoveryQueue.mac(key(1), "x").equals(good.tag("x")), "byte path and MAC object agree");

        System.out.println("OK KingCheckpointMacCheck " + checks + " checks");
    }
}
