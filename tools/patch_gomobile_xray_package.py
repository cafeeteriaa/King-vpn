#!/usr/bin/env python3
"""Relocate Xray's gomobile Java/JNI bridge so it can coexist with libbox's go.Seq."""
from __future__ import annotations
import argparse
from pathlib import Path


def read_source(path: Path) -> str:
    """Read text without universal-newline conversion."""
    with path.open("r", encoding="utf-8", newline="") as stream:
        return stream.read()


def write_source(path: Path, source: str) -> None:
    """Write text without changing the source file's newline convention."""
    with path.open("w", encoding="utf-8", newline="") as stream:
        stream.write(source)

def replace_once(path: Path, old: str, new: str, label: str) -> None:
    source = read_source(path)
    newline = "\r\n" if "\r\n" in source else "\n"
    old = old.replace("\n", newline)
    new = new.replace("\n", newline)
    if new in source:
        return
    count = source.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly one anchor in {path}, found {count}")
    write_source(path, source.replace(old, new, 1))

def replace_all(path: Path, old: str, new: str, label: str) -> int:
    source = read_source(path)
    count = source.count(old)
    if count:
        write_source(path, source.replace(old, new))
    elif new not in source:
        raise RuntimeError(f"{label}: expected source anchor in {path}")
    return count

def replace_seq_path(path: Path, replacement: str, label: str) -> None:
    source = read_source(path)
    placeholder = "__KING_XRAY_SEQ_PATH__"
    source = source.replace(replacement, placeholder)
    count = source.count("go/Seq")
    if count == 0 and placeholder not in source:
        raise RuntimeError(f"{label}: expected source anchor in {path}")
    source = source.replace("go/Seq", replacement)
    source = source.replace(placeholder, replacement)
    write_source(path, source)


def patch(root: Path, package: str) -> None:
    bind = root / "bind"
    genjava = bind / "genjava.go"
    seq_java = bind / "java" / "Seq.java"
    seq_c = bind / "java" / "seq_android.c.support"
    seq_h = bind / "java" / "seq_android.h"
    context_c = bind / "java" / "context_android.c"
    if not all(path.is_file() for path in (genjava, seq_java, seq_c, seq_h, context_c)):
        raise RuntimeError("Pinned gomobile source tree is incomplete")
    java_path = package.replace(".", "/") + "/go"
    jni_prefix = package.replace(".", "_") + "_go"
    replace_once(genjava, "import go.Seq;", f"import {package}.go.Seq;", "Xray generated Java Seq import")
    replace_once(
        genjava,
        'if pkg == nil {\n\t\treturn "go"\n\t}',
        'if pkg == nil {\n\t\tif pkgPrefix != "" {\n\t\t\treturn pkgPrefix + ".go"\n\t\t}\n\t\treturn "go"\n\t}',
        "Xray Java package prefix for gomobile runtime package",
    )
    replace_once(seq_java, "package go;", f"package {package}.go;", "Xray Seq package")
    replace_once(seq_java, "import go.Universe;", f"import {package}.go.Universe;", "Xray Universe import")
    replace_all(seq_c, "Java_go_Seq_", f"Java_{jni_prefix}_Seq_", "Xray Seq JNI symbols")
    replace_all(context_c, "Java_go_Seq_", f"Java_{jni_prefix}_Seq_", "Xray Seq context JNI symbol")
    replace_seq_path(seq_c, java_path + "/Seq", "Xray Seq JNI class descriptors")
    replace_seq_path(seq_h, java_path + "/Seq", "Xray Seq diagnostic tag")
    checks = {
        "genjava.go": (read_source(genjava), ("import go.Seq;", 'if pkg == nil {\n\t\treturn "go"\n\t}')),
        "Seq.java": (read_source(seq_java), ("package go;", "import go.Universe;")),
        "seq_android.c.support": (read_source(seq_c), ("Java_go_Seq_",)),
        "context_android.c": (read_source(context_c), ("Java_go_Seq_",)),
    }
    for name, (source, forbidden) in checks.items():
        for token in forbidden:
            if token in source:
                raise RuntimeError(f"Xray gomobile relocation incomplete: {name} still contains {token!r}")
    for path in (seq_c, seq_h):
        source = read_source(path)
        if "go/Seq" in source.replace(java_path + "/Seq", ""):
            raise RuntimeError(f"Xray gomobile relocation incomplete: {path} still has an unqualified go/Seq path")
        if java_path + "/Seq" not in source:
            raise RuntimeError(f"Xray gomobile relocation missing expected class path in {path}")
    print(f"OK: isolated Xray gomobile Java/JNI bridge under {package}.go")

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("gomobile_root", type=Path)
    parser.add_argument("--package", default="org.kingvpn.xray")
    args = parser.parse_args()
    patch(args.gomobile_root.resolve(), args.package)

if __name__ == "__main__":
    main()
