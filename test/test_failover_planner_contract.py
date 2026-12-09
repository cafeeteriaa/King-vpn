"""Failover planner: Java behavioural checks, differential test against a transcription of
the service's real parseBackups/startFlow loop, and mutation testing of the planner."""
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLANNER = ROOT / "android_src" / "KingFailoverPlanner.java"
IDS = ROOT / "android_src" / "KingCoreIds.java"
CHECK = ROOT / "tools" / "java_test" / "KingFailoverPlannerCheck.java"
DIFF = ROOT / "tools" / "java_test" / "KingFailoverPlannerDiff.java"
MAX_BACKUPS = 8
ALIAS = {"leaf": "nthlink", "ss": "shadowsocks", "wg": "wireguard",
         "hysteria": "hysteria2", "sing-box": "sing_box", "amnezia-wg": "amneziawg"}


def norm(raw):
    r = raw.strip().lower()
    if r == "":
        return "xray"
    return ALIAS.get(r, r)


def model(first_cfg, first_raw, backups):
    """Transcription of the service: parseBackups (cap + default core) then startFlow."""
    if first_cfg == "":
        return None  # onStartCommand rejects empty config; planner fails closed
    first_core = norm(first_raw)
    accepted = []
    for cfg, raw in backups:
        if len(accepted) >= MAX_BACKUPS:
            break
        if cfg == "":
            continue
        core = first_core if raw.strip() == "" else norm(raw)
        accepted.append((cfg, core))
    servers = [(first_cfg, first_core)]
    for cfg, core in accepted:
        if len(servers) > MAX_BACKUPS:
            break
        if cfg != first_cfg or core != first_core:
            if not any(e == (cfg, core) for e in servers):
                servers.append((cfg, core))
    return servers


def _wire(raw):
    # tokens are space-separated; a whitespace-only core is encoded as "_" for the Java harness
    return "_" if raw == " " else raw


def encode(first_cfg, first_raw, backups):
    parts = ["F:%s:%s" % (first_cfg, _wire(first_raw))]
    parts += ["B:%s:%s" % (c, _wire(r)) for c, r in backups]
    return " ".join(parts)


def expected_line(result):
    if result is None or not result:
        return "EMPTY"
    return "OK " + " ".join("%s:%s" % (c, k) for c, k in result)


def random_cases(seed, n):
    rng = random.Random(seed)
    cores = ["", " ", "xray", "sing_box", "leaf", "hysteria", "wg", "ss", "amnezia-wg", "unknownx", "XRAY"]
    cfgs = list("ABCDE")
    cases = []
    for _ in range(n):
        first_cfg = "" if rng.random() < 0.05 else rng.choice(cfgs)
        first_raw = rng.choice(cores)
        backups = []
        for _ in range(rng.randint(0, 13)):
            cfg = "" if rng.random() < 0.1 else rng.choice(cfgs)
            backups.append((cfg, rng.choice(cores)))
        cases.append((first_cfg, first_raw, backups))
    return cases


def _java():
    java = shutil.which("java")
    if java is None:
        return None
    mods = subprocess.run([java, "--list-modules"], capture_output=True, text=True, timeout=60)
    return java if "jdk.compiler" in mods.stdout else None


def _compile(out, sources):
    java = _java()
    build = subprocess.run([java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-Xlint:all", "-d", out]
                           + [str(s) for s in sources], capture_output=True, text=True, timeout=240)
    return build


class FailoverPlannerContractTest(unittest.TestCase):
    def setUp(self):
        if _java() is None:
            self.skipTest("java with jdk.compiler not available")

    def test_java_behavioural_checks_pass(self):
        with tempfile.TemporaryDirectory() as out:
            build = _compile(out, [IDS, PLANNER, CHECK, DIFF])
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([_java(), "-cp", out, "com.kingvpn.king_vpn.KingFailoverPlannerCheck"],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("KingFailoverPlannerCheck OK", run.stdout)

    def test_differential_matches_service_loop_on_random_cases(self):
        cases = random_cases(seed=7, n=500)
        with tempfile.TemporaryDirectory() as out:
            build = _compile(out, [IDS, PLANNER, DIFF])
            self.assertEqual(build.returncode, 0, build.stderr)
            payload = "\n".join(encode(*c) for c in cases) + "\n"
            run = subprocess.run([_java(), "-cp", out, "com.kingvpn.king_vpn.KingFailoverPlannerDiff"],
                                 input=payload, capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        got = run.stdout.splitlines()
        self.assertEqual(len(got), len(cases))
        mismatches = []
        for case, line in zip(cases, got):
            want = expected_line(model(*case))
            if line != want:
                mismatches.append((encode(*case), want, line))
        self.assertEqual(mismatches, [], mismatches[:3])
        # The generator must actually exercise the interesting branches.
        self.assertTrue(any(len(c[2]) > MAX_BACKUPS for c in cases))
        self.assertTrue(any(line == "EMPTY" for line in got))
        self.assertTrue(any("unknownx" in line for line in got))

    def test_mutations_are_detected(self):
        original = PLANNER.read_text(encoding="utf-8")
        mutants = {
            "remove deduplication": ("if (!duplicate) out.add(b);", "out.add(b);"),
            # Equivalent mutant: after stage 1 at most 8 backups reach stage 2 and the plan starts
            # with 1 entry, so out.size() can never exceed MAX_BACKUPS before the last backup.
            "EQUIVALENT remove stage-2 cut": ("if (out.size() > MAX_BACKUPS) break;", ""),
            "remove stage-1 MAX_BACKUPS cap": ("if (accepted.size() >= MAX_BACKUPS) break;", ""),
            "reverse priority order": ("out.add(first);", "out.add(first); Collections.reverse(accepted);"),
        }
        cases = random_cases(seed=7, n=500)
        for label, (old, new) in mutants.items():
            with self.subTest(mutant=label):
                self.assertEqual(original.count(old), 1, "mutation anchor must be unique")
                mutated = original.replace(old, new)
                with tempfile.TemporaryDirectory() as d:
                    src = Path(d) / "src"
                    src.mkdir()
                    (src / "KingFailoverPlanner.java").write_text(mutated, encoding="utf-8")
                    out = Path(d) / "out"
                    out.mkdir()
                    srcs = [IDS, src / "KingFailoverPlanner.java", CHECK, DIFF]
                    build = _compile(str(out), srcs)
                    if build.returncode != 0:
                        continue  # a non-compiling mutant is trivially rejected
                    check = subprocess.run([_java(), "-cp", str(out), "com.kingvpn.king_vpn.KingFailoverPlannerCheck"],
                                           capture_output=True, text=True, timeout=60)
                    diff_run = subprocess.run([_java(), "-cp", str(out), "com.kingvpn.king_vpn.KingFailoverPlannerDiff"],
                                              input="\n".join(encode(*c) for c in cases) + "\n",
                                              capture_output=True, text=True, timeout=120)
                    diff_bad = 0
                    for case, line in zip(cases, diff_run.stdout.splitlines()):
                        if line != expected_line(model(*case)):
                            diff_bad += 1
                    detected = check.returncode != 0 or diff_bad > 0
                    if label.startswith("EQUIVALENT"):
                        # An equivalent mutant must be indistinguishable from the original.
                        self.assertFalse(detected, "equivalent mutant changed behaviour: " + label)
                        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
                    else:
                        self.assertTrue(detected, "mutant survived: " + label)


if __name__ == "__main__":
    unittest.main()
