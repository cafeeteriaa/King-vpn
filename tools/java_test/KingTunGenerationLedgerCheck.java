package com.kingvpn.king_vpn;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/** Deterministic ownership and concurrency contracts for the process-scoped TUN ledger. */
public final class KingTunGenerationLedgerCheck {
    private static int checks;
    private static void check(boolean ok, String message) {
        checks++;
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        KingTunGenerationLedger ledger = new KingTunGenerationLedger();
        long first = ledger.open();
        long second = ledger.open();
        check(first > 0L && second > first, "generation IDs are positive and monotonic");
        check(ledger.claimTun(first) == KingTunGenerationLedger.Decision.ALLOWED,
                "first generation claims the TUN");
        check(ledger.claimTun(first) == KingTunGenerationLedger.Decision.ALLOWED,
                "TUN claim is idempotent for its owner");
        check(ledger.claimTun(second) == KingTunGenerationLedger.Decision.DENIED_OWNED_BY_OTHER,
                "second generation cannot steal an owned TUN");
        check(ledger.startNative(first) == KingTunGenerationLedger.Decision.ALLOWED,
                "native start requires and accepts matching TUN owner");
        check(ledger.startNative(second) == KingTunGenerationLedger.Decision.DENIED_WRONG_STATE,
                "non-TUN owner cannot start native core");
        check(ledger.reportNative(second, KingTunGenerationLedger.NativeState.STOPPED)
                        == KingTunGenerationLedger.Decision.DENIED_STALE,
                "stale generation cannot report native state");
        check(ledger.reportNative(first, null) == KingTunGenerationLedger.Decision.DENIED_WRONG_STATE,
                "null native observation is rejected");
        check(ledger.nativeState() == KingTunGenerationLedger.NativeState.RUNNING,
                "invalid observation cannot mutate native state");
        check(ledger.reportNative(first, KingTunGenerationLedger.NativeState.UNCERTAIN)
                        == KingTunGenerationLedger.Decision.ALLOWED,
                "uncertain native state is retained as owned");
        check(ledger.releaseTun(first, true)
                        == KingTunGenerationLedger.Decision.DENIED_NATIVE_NOT_STOPPED,
                "uncertain native state prevents TUN release");
        check(ledger.reportNative(first, KingTunGenerationLedger.NativeState.STOPPED)
                        == KingTunGenerationLedger.Decision.ALLOWED,
                "verified stop clears native ownership");
        check(ledger.releaseTun(first, false)
                        == KingTunGenerationLedger.Decision.DENIED_NATIVE_NOT_STOPPED,
                "unverified release is rejected");
        check(ledger.releaseTun(first, true) == KingTunGenerationLedger.Decision.ALLOWED,
                "verified owner release succeeds");
        check(ledger.releaseTun(first, true) == KingTunGenerationLedger.Decision.DENIED_STALE,
                "release cannot be repeated by a former owner");

        check(ledger.claimTun(second) == KingTunGenerationLedger.Decision.ALLOWED,
                "second generation can claim after release");
        check(ledger.startNative(second) == KingTunGenerationLedger.Decision.ALLOWED,
                "second generation starts its own core");
        ledger.markDestroyed(second);
        java.util.Map<String, Object> orphan = ledger.snapshot(second);
        check(Boolean.TRUE.equals(orphan.get("generationDestroyed"))
                        && Boolean.TRUE.equals(orphan.get("orphanedTun"))
                        && Boolean.TRUE.equals(orphan.get("orphanedNativeCore")),
                "destroyed generation remains live while owning process resources");
        check(Boolean.TRUE.equals(orphan.get("mayAttemptRelease")),
                "orphan owner remains eligible to complete safe release");
        boolean immutable = false;
        try { orphan.put("tamper", true); } catch (UnsupportedOperationException expected) { immutable = true; }
        check(immutable, "ownership snapshot is immutable");
        check(ledger.claimTun(first) == KingTunGenerationLedger.Decision.DENIED_OWNED_BY_OTHER,
                "new generation cannot claim orphaned TUN");
        check(ledger.reportNative(second, KingTunGenerationLedger.NativeState.STOPPED)
                        == KingTunGenerationLedger.Decision.ALLOWED,
                "orphan owner can report verified native stop");
        check(ledger.releaseTun(second, true) == KingTunGenerationLedger.Decision.ALLOWED,
                "orphan owner can safely release its TUN");
        check(!ledger.isLive(second), "destroyed idle generation retires after release");
        check(ledger.reportNative(second, KingTunGenerationLedger.NativeState.RUNNING)
                        == KingTunGenerationLedger.Decision.DENIED_UNKNOWN_GENERATION,
                "retired generation callbacks are rejected");

        check(ledger.releaseTun(999_999L, true)
                        == KingTunGenerationLedger.Decision.DENIED_UNKNOWN_GENERATION,
                "unknown generation cannot release resources");
        check(ledger.claimTun(0L) == KingTunGenerationLedger.Decision.DENIED_UNKNOWN_GENERATION,
                "zero sentinel is not a valid generation");

        // Exactly one contender can own a fresh TUN under simultaneous claims.
        final KingTunGenerationLedger concurrent = new KingTunGenerationLedger();
        final int count = 24;
        final CountDownLatch ready = new CountDownLatch(count);
        final CountDownLatch go = new CountDownLatch(1);
        final AtomicInteger allowed = new AtomicInteger();
        final List<Long> ids = new ArrayList<>();
        for (int i = 0; i < count; i++) ids.add(concurrent.open());
        List<Thread> workers = new ArrayList<>();
        for (final long id : ids) {
            Thread worker = new Thread(() -> {
                ready.countDown();
                try { go.await(); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt(); return;
                }
                if (concurrent.claimTun(id) == KingTunGenerationLedger.Decision.ALLOWED) {
                    allowed.incrementAndGet();
                }
            }, "ledger-claim-" + id);
            workers.add(worker);
            worker.start();
        }
        ready.await();
        go.countDown();
        for (Thread worker : workers) worker.join(10_000L);
        for (Thread worker : workers) check(!worker.isAlive(), "claim contender terminates");
        check(allowed.get() == 1, "concurrent claims produce exactly one TUN owner");
        check(concurrent.tunOwner() != 0L, "winner remains the sole recorded TUN owner");

        System.out.println("OK KingTunGenerationLedgerCheck: " + checks + " assertions passed");
    }
}
