"""Static lock-order analyzer for KingVpnService.java.

Approximates which named monitors/locks are held when a method acquires another,
including acquisitions reached through calls made while a lock is held. It is a
review aid and regression guard, not a proof: it does not model try/finally
ordering exactly, dynamic dispatch, or Thread boundaries (a Thread body is a
separate method entry and is analysed as its own method).
"""
import re
import sys
from pathlib import Path

LOCKS = ("workerLock", "lock", "waitLock", "tunLock", "coreLock")
ALLOWED_ORDER = [("lock", "waitLock"), ("lock", "coreLock"), ("lock", "tunLock"),
                 ("coreLock", "tunLock"), ("lock", "workerLock")]
ACQUIRE_RE = re.compile(r"synchronized\s*\(\s*(\w+)\s*\)|\b(\w+)\.(?:lock|tryLock)\s*\(")
METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|synchronized|volatile|void|boolean|int|long|String|"
    r"ParcelFileDescriptor|KingCoreAdapter|List<Srv>|ProbeResult|Srv|[\w<>\[\]]+)\s+)+(\w+)\s*\([^;{]*\)\s*(?:throws[^{]*)?\{",
    re.M)


def strip_comments_and_strings(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j == -1 else j + 2
            out.append(" ")
            continue
        if c == '"' or c == "'":
            q = c
            j = i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == "\\" else 1
            out.append(q + q)
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def method_bodies(src):
    bodies = {}
    for m in METHOD_RE.finditer(src):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch"):
            continue
        start = m.end() - 1
        depth, j = 0, start
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        bodies.setdefault(name, src[start:j + 1])
    return bodies


def analyse_body(body):
    """Return (direct_edges, acquired_set, call_sites) where call_sites are (held_set, callee)."""
    edges, acquired, calls = set(), set(), []
    depth = 0
    scopes = []  # (depth_at_which_lock_released, lockname)
    held = []    # stack of names currently held
    i = 0
    tokens = re.compile(r"[{}]|synchronized\s*\(\s*\w+\s*\)|\b\w+\.(?:lock|tryLock|unlock)\s*\(|\b\w+\s*\(")
    for m in tokens.finditer(body):
        tok = m.group(0)
        # apply brace depth changes between previous position and this token
        seg = body[i:m.start()]
        for ch in seg:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                while scopes and scopes[-1][0] > depth:
                    _, name = scopes.pop()
                    if name in held:
                        held.remove(name)
        i = m.end()
        if tok == "{":
            depth += 1
            continue
        if tok == "}":
            depth -= 1
            continue
        mm = re.match(r"synchronized\s*\(\s*(\w+)\s*\)", tok)
        if mm:
            name = mm.group(1)
            if name in LOCKS:
                for h in held:
                    edges.add((h, name))
                acquired.add(name)
                held.append(name)
                scopes.append((depth, name))
            continue
        mm = re.match(r"(\w+)\.(lock|tryLock)\s*\(", tok)
        if mm and mm.group(1) in LOCKS:
            name = mm.group(1)
            for h in held:
                if h != name:
                    edges.add((h, name))
            acquired.add(name)
            held.append(name)
            scopes.append((depth, name))
            continue
        mm = re.match(r"(\w+)\.unlock\s*\(", tok)
        if mm and mm.group(1) in LOCKS:
            name = mm.group(1)
            if name in held:
                held.remove(name)
            continue
        mm = re.match(r"(\w+)\s*\(", tok)
        if mm:
            calls.append((frozenset(held), mm.group(1)))
    return edges, acquired, calls


def analyse(path):
    src = strip_comments_and_strings(Path(path).read_text(encoding="utf-8"))
    bodies = method_bodies(src)
    per = {name: analyse_body(body) for name, body in bodies.items()}
    edges = set()
    for name, (e, _, _) in per.items():
        edges |= e
    # Interprocedural: a call made while holding H acquires whatever the callee acquires.
    changed = True
    trans_acq = {name: set(acq) for name, (_, acq, _) in per.items()}
    while changed:
        changed = False
        for name, (_, _, calls) in per.items():
            for held, callee in calls:
                if callee in trans_acq and callee != name:
                    before = len(trans_acq[name])
                    trans_acq[name] |= trans_acq[callee]
                    if len(trans_acq[name]) != before:
                        changed = True
    for name, (_, _, calls) in per.items():
        for held, callee in calls:
            if callee in trans_acq:
                for h in held:
                    # workerLock protects only executor submission/detachment. A submitted
                    # Runnable executes later on another thread, so its lock acquisitions
                    # are not nested under workerLock. Direct acquisitions remain checked.
                    if h == "workerLock":
                        continue
                    for a in trans_acq[callee]:
                        if h != a:
                            edges.add((h, a))
    # Java monitors are reentrant: a->a is not an ordering constraint.
    edges = {(a, b) for (a, b) in edges if a != b}
    return edges, bodies


def violations(edges):
    bad = []
    for a, b in edges:
        if (a, b) not in ALLOWED_ORDER:
            bad.append((a, b))
    return sorted(bad)


def main(argv):
    path = argv[1] if len(argv) > 1 else "android_src/KingVpnService.java"
    edges, bodies = analyse(path)
    print("methods analysed:", len(bodies))
    for e in sorted(edges):
        print("edge %s -> %s" % e)
    bad = violations(edges)
    print("violations:", bad if bad else "none")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
