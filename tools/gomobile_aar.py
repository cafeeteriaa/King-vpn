"""Safely deduplicate identical gomobile Java runtime classes across Android AARs."""
from __future__ import annotations

import hashlib
import io
import os
import tempfile
import zipfile
from pathlib import Path


def _jar_classes(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data), "r") as jar:
        return {
            info.filename: jar.read(info.filename)
            for info in jar.infolist()
            if info.filename.endswith(".class")
        }


def _rewrite_jar_without(data: bytes, removed: set[str]) -> bytes:
    source = io.BytesIO(data)
    output = io.BytesIO()
    with zipfile.ZipFile(source, "r") as original:
        with zipfile.ZipFile(output, "w") as rewritten:
            for info in original.infolist():
                if info.filename in removed:
                    continue
                rewritten.writestr(info, original.read(info.filename))
    return output.getvalue()


def dedupe_shared_runtime_classes(libbox_aar: Path, libv2ray_aar: Path) -> int:
    """Remove only byte-identical go.* classes from libbox, retaining Xray's copy.

    A differing or non-go duplicate is a hard error: dropping it could break one
    of the native runtimes. The original AAR is replaced atomically only after
    every duplicate has been proven byte-identical.
    """
    libbox_aar = Path(libbox_aar)
    libv2ray_aar = Path(libv2ray_aar)
    if not libbox_aar.is_file() or not libv2ray_aar.is_file():
        raise FileNotFoundError(f"Required gomobile AAR missing: {libbox_aar}, {libv2ray_aar}")

    with zipfile.ZipFile(libbox_aar, "r") as box:
        box_entries = [(info, box.read(info.filename)) for info in box.infolist()]
    with zipfile.ZipFile(libv2ray_aar, "r") as v2ray:
        v2ray_entries = {info.filename: v2ray.read(info.filename) for info in v2ray.infolist()}

    box_files = {info.filename: data for info, data in box_entries}
    if "classes.jar" not in box_files or "classes.jar" not in v2ray_entries:
        raise RuntimeError("Both gomobile AARs must contain classes.jar")

    box_classes = _jar_classes(box_files["classes.jar"])
    v2ray_classes = _jar_classes(v2ray_entries["classes.jar"])
    duplicates = sorted(set(box_classes).intersection(v2ray_classes))
    unexpected = [name for name in duplicates if not name.startswith('go/')]
    if unexpected:
        raise RuntimeError("Non-gomobile duplicate classes require explicit resolution: " +
                           ", ".join(unexpected[:30]))

    different = [
        name for name in duplicates
        if box_classes[name] != v2ray_classes[name]
    ]
    if different:
        detail = [
            f"{name} (libbox={hashlib.sha256(box_classes[name]).hexdigest()[:12]}, "
            f"libv2ray={hashlib.sha256(v2ray_classes[name]).hexdigest()[:12]})"
            for name in different[:30]
        ]
        raise RuntimeError(
            "gomobile go.* classes differ; refusing to discard either runtime: " +
            "; ".join(detail)
        )

    jni_duplicates = sorted(
        name for name in set(box_files).intersection(v2ray_entries)
        if name.startswith("jni/")
    )
    different_jni = [
        name for name in jni_duplicates
        if box_files[name] != v2ray_entries[name]
    ]
    if different_jni:
        detail = [
            f"{name} (libbox={hashlib.sha256(box_files[name]).hexdigest()[:12]}, "
            f"libv2ray={hashlib.sha256(v2ray_entries[name]).hexdigest()[:12]})"
            for name in different_jni[:30]
        ]
        raise RuntimeError(
            "Shared gomobile JNI libraries differ; refusing to discard either runtime: " +
            "; ".join(detail)
        )

    if not duplicates and not jni_duplicates:
        print("OK: no duplicate Java classes or JNI libraries between libbox and libv2ray")
        return 0

    removed = set(duplicates)
    rewritten_jar = _rewrite_jar_without(box_files["classes.jar"], removed) if removed else box_files["classes.jar"]
    removed_jni = set(jni_duplicates)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as aar:
        for info, data in box_entries:
            if info.filename in removed_jni:
                continue
            aar.writestr(info, rewritten_jar if info.filename == "classes.jar" else data)

    fd, temp_name = tempfile.mkstemp(prefix=libbox_aar.name + ".", suffix=".tmp",
                                     dir=str(libbox_aar.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(output.getvalue())
        os.replace(temp_name, libbox_aar)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)

    print(f"OK: removed {len(removed)} byte-identical shared go.* classes and {len(removed_jni)} identical JNI libraries from libbox; Xray retains the common bridge")
    return len(removed)
