"""Executable contract tests for generation-scoped Xray runtime evidence."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class XrayEvidenceLedgerTest(unittest.TestCase):
    def test_stale_unknown_and_non_monotonic_evidence_cannot_authorize_release(self):
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "src/com/kingvpn/king_vpn"
            package.mkdir(parents=True)
            source = package / "KingXrayEvidenceLedger.java"
            source.write_text((ROOT / "android_src/KingXrayEvidenceLedger.java").read_text(encoding="utf-8"),
                              encoding="utf-8")
            harness = package / "KingXrayEvidenceLedgerCheck.java"
            harness.write_text(r'''package com.kingvpn.king_vpn;
public final class KingXrayEvidenceLedgerCheck {
    private static int assertions;
    private static void check(boolean value, String message) {
        assertions++;
        if (!value) throw new AssertionError(message);
    }
    public static void main(String[] args) {
        KingXrayEvidenceLedger ledger = new KingXrayEvidenceLedger();
        long first = ledger.beginGeneration();
        check(!ledger.authorizesTunRelease(first), "unknown initial state must fail closed");
        check(ledger.record(first, KingXrayEvidenceLedger.State.STOPPED, 100L, "confirmed"),
                "current evidence should be accepted");
        check(ledger.authorizesTunRelease(first), "fresh STOPPED evidence should authorize matching generation");
        check(ledger.authorizesTunRelease(first, 150L, 50L), "evidence at age limit should remain valid");
        check(ledger.snapshot().isFresh(150L, 50L), "snapshot should expose bounded freshness");
        check(ledger.snapshot().isVerifiedStopped(first, 150L, 50L),
                "fresh matching STOPPED evidence should be classified as verified stopped");
        check(!ledger.snapshot().isVerifiedRunning(first, 150L, 50L),
                "STOPPED evidence must not be classified as running");
        check(!ledger.authorizesTunRelease(first, 151L, 50L), "expired evidence must not authorize release");
        check(!ledger.authorizesTunRelease(first, 99L, 50L), "regressing current time must fail closed");
        check(!ledger.authorizesTunRelease(first, 100L, -1L), "negative evidence age limit must fail closed");
        long second = ledger.beginGeneration();
        check(!ledger.authorizesTunRelease(second), "new generation must invalidate old STOPPED evidence");
        check(!ledger.record(first, KingXrayEvidenceLedger.State.STOPPED, 101L, "stale"),
                "stale generation must be rejected");
        check(!ledger.authorizesTunRelease(second), "stale evidence must not authorize release");
        check(ledger.record(second, KingXrayEvidenceLedger.State.UNKNOWN, 102L, "query timeout"),
                "UNKNOWN observation should be retained");
        check(!ledger.authorizesTunRelease(second), "UNKNOWN must never authorize release");
        check(!ledger.snapshot().isVerifiedStopped(second, 102L, 0L),
                "UNKNOWN must not be classified as verified stopped");
        check(ledger.snapshot().belongsTo(second), "snapshot must identify its active generation");
        check(!ledger.record(second, KingXrayEvidenceLedger.State.STOPPED, 99L, "clock regression"),
                "regressing monotonic timestamp must be rejected");
        check(!ledger.authorizesTunRelease(second), "rejected observation must not replace UNKNOWN");
        check(ledger.record(second, KingXrayEvidenceLedger.State.STOPPED, 103L, "fresh stop"),
                "fresh STOPPED observation should be accepted");
        check(ledger.authorizesTunRelease(second), "fresh matching STOPPED evidence should authorize release");

        // System.nanoTime is allowed to wrap from Long.MAX_VALUE to Long.MIN_VALUE.
        // A short positive elapsed interval across that boundary must remain valid.
        KingXrayEvidenceLedger wrapped = new KingXrayEvidenceLedger();
        long wrappedGeneration = wrapped.beginGeneration();
        long beforeWrap = Long.MAX_VALUE - 5L;
        long afterWrap = Long.MIN_VALUE + 5L;
        check(wrapped.record(wrappedGeneration, KingXrayEvidenceLedger.State.STOPPED,
                beforeWrap, "before nanoTime wrap"), "pre-wrap observation is accepted");
        check(wrapped.snapshot().isFresh(afterWrap, 11L),
                "freshness uses wrap-safe elapsed time across nanoTime overflow");
        check(wrapped.authorizesTunRelease(wrappedGeneration, afterWrap, 11L),
                "fresh STOPPED evidence remains usable across nanoTime overflow");
        check(!wrapped.record(wrappedGeneration, KingXrayEvidenceLedger.State.RUNNING,
                beforeWrap - 1L, "regressed before wrap"), "pre-wrap regression is rejected");
        check(wrapped.authorizesTunRelease(wrappedGeneration, afterWrap, 11L),
                "rejected regression cannot overwrite wrapped STOPPED evidence");
        System.out.println("KingXrayEvidenceLedgerCheck: " + assertions + " assertions passed");
    }
}''', encoding="utf-8")
            build = subprocess.run(["javac", "-d", str(root / "classes"), str(source), str(harness)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(["java", "-cp", str(root / "classes"),
                                  "com.kingvpn.king_vpn.KingXrayEvidenceLedgerCheck"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("26 assertions passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
