#!/usr/bin/env python3
"""Structural and ABI verification for the pinned KING Xray Android AAR.

This verifies packaging, gomobile namespace isolation, and the ARM64 ELF header.
It does not claim that Android can load the library or that a VPN session works.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zipfile
from pathlib import Path


REQUIRED_AAR_ENTRIES = (
    "AndroidManifest.xml",
    "classes.jar",
    "assets/geoip.dat",
    "assets/geosite.dat",
    "jni/arm64-v8a/libgojni.so",
)
REQUIRED_CLASSES = (
    "org/kingvpn/xray/go/Seq.class",
    "org/kingvpn/xray/libv2ray/Libv2ray.class",
    "org/kingvpn/xray/libv2ray/CoreController.class",
    "org/kingvpn/xray/libv2ray/CoreCallbackHandler.class",
    "org/kingvpn/xray/libv2ray/DialerController.class",
    "org/kingvpn/xray/libv2ray/ProcessFinder.class",
)
FORBIDDEN_CLASSES = (
    "go/Seq.class",
    "go/Universe.class",
    "libv2ray/Libv2ray.class",
)
EXPECTED_JNI_PREFIX = b"Java_org_kingvpn_xray_go_Seq_"
REQUIRED_JNI_SYMBOLS = (
    "Java_org_kingvpn_xray_go_Seq_init",
    "Java_org_kingvpn_xray_go_Seq_destroyRef",
    "Java_org_kingvpn_xray_go_Seq_incGoRef",
    "Java_org_kingvpn_xray_go_Seq_setContext",
)
LEGACY_JNI_PREFIX = "Java_go_Seq_"


class VerificationError(RuntimeError):
    """Raised when an AAR violates the pinned Xray packaging contract."""


def exported_elf_symbols(data: bytes) -> tuple[str, ...]:
    """Return exported global/weak symbols from ELF64 little-endian .dynsym."""
    if len(data) < 64 or data[:4] != bytes((0x7f, 0x45, 0x4c, 0x46)):
        raise VerificationError("libgojni.so does not have a valid ELF header")
    if data[4] != 2 or data[5] != 1:
        raise VerificationError("libgojni.so must be 64-bit little-endian ELF")
    section_offset = struct.unpack_from("<Q", data, 40)[0]
    section_entry_size, section_count = struct.unpack_from("<HH", data, 58)
    if section_entry_size < 64 or section_count == 0:
        raise VerificationError("ELF section table is missing or malformed")
    if section_offset + section_entry_size * section_count > len(data):
        raise VerificationError("ELF section table extends beyond the library")
    sections = []
    for index in range(section_count):
        base = section_offset + index * section_entry_size
        kind = struct.unpack_from("<I", data, base + 4)[0]
        offset, size = struct.unpack_from("<QQ", data, base + 24)
        link = struct.unpack_from("<I", data, base + 40)[0]
        entry_size = struct.unpack_from("<Q", data, base + 56)[0]
        # SHT_NOBITS (e.g. .bss) occupies memory but has no bytes in the file;
        # its sh_offset/sh_size may therefore extend past EOF by ELF design.
        # All file-backed sections must still be fully contained in the library.
        if kind != 8 and offset + size > len(data):
            raise VerificationError("ELF section extends beyond the library")
        sections.append((kind, offset, size, link, entry_size))
    result = []
    for kind, offset, size, link, entry_size in sections:
        if kind != 11:  # SHT_DYNSYM
            continue
        if entry_size < 24 or size % entry_size or link >= len(sections):
            raise VerificationError("ELF dynamic symbol table is malformed")
        _, strings_offset, strings_size, _, _ = sections[link]
        strings = data[strings_offset:strings_offset + strings_size]
        for position in range(offset, offset + size, entry_size):
            name_offset = struct.unpack_from("<I", data, position)[0]
            info, other, section_index = struct.unpack_from("<BBH", data, position + 4)
            binding, visibility = info >> 4, other & 3
            if name_offset == 0 or binding not in (1, 2) or visibility not in (0, 3) or section_index == 0:
                continue
            if name_offset >= len(strings):
                raise VerificationError("ELF dynamic symbol name offset is invalid")
            end = strings.find(bytes((0,)), name_offset)
            if end < 0:
                raise VerificationError("ELF dynamic symbol name is unterminated")
            result.append(strings[name_offset:end].decode("utf-8", errors="replace"))
    return tuple(result)


def verify_aar(path: Path, provenance_path: Path | None = None) -> dict[str, object]:
    path = Path(path)
    if not path.is_file() or path.stat().st_size == 0:
        raise VerificationError(f"AAR is missing or empty: {path}")

    try:
        with zipfile.ZipFile(path) as aar:
            bad_entry = aar.testzip()
            if bad_entry is not None:
                raise VerificationError(f"AAR CRC failure in entry: {bad_entry}")
            aar_names = set(aar.namelist())
            missing = [name for name in REQUIRED_AAR_ENTRIES if name not in aar_names]
            if missing:
                raise VerificationError("AAR missing required entries: " + ", ".join(missing))

            classes_bytes = aar.read("classes.jar")
            native_bytes = aar.read("jni/arm64-v8a/libgojni.so")
            geoip_bytes = aar.read("assets/geoip.dat")
            geosite_bytes = aar.read("assets/geosite.dat")
    except (OSError, zipfile.BadZipFile, KeyError) as error:
        raise VerificationError(f"Unable to read Xray AAR: {error}") from error

    if not geoip_bytes or not geosite_bytes:
        raise VerificationError("Xray geoip/geosite assets must be non-empty")

    try:
        import io
        with zipfile.ZipFile(io.BytesIO(classes_bytes)) as classes:
            bad_class_entry = classes.testzip()
            if bad_class_entry is not None:
                raise VerificationError(f"classes.jar CRC failure in entry: {bad_class_entry}")
            class_names = set(classes.namelist())
    except (OSError, zipfile.BadZipFile) as error:
        raise VerificationError(f"classes.jar is not a valid ZIP/JAR: {error}") from error

    missing_classes = [name for name in REQUIRED_CLASSES if name not in class_names]
    if missing_classes:
        raise VerificationError("AAR missing relocated Xray classes: " + ", ".join(missing_classes))
    collisions = [name for name in FORBIDDEN_CLASSES if name in class_names]
    if collisions:
        raise VerificationError("Xray AAR contains unrelocated gomobile classes: " + ", ".join(collisions))

    if len(native_bytes) < 20 or native_bytes[:4] != bytes((0x7f, 0x45, 0x4c, 0x46)):
        raise VerificationError("libgojni.so does not have a valid ELF header")
    if native_bytes[4] != 2 or native_bytes[5] != 1:
        raise VerificationError("libgojni.so must be 64-bit little-endian ELF")
    machine = struct.unpack_from("<H", native_bytes, 18)[0]
    if machine != 183:
        raise VerificationError(f"libgojni.so ELF machine is {machine}; expected AArch64 (183)")
    jni_symbols = exported_elf_symbols(native_bytes)
    relocated_symbols = [name for name in jni_symbols if name.startswith(EXPECTED_JNI_PREFIX.decode("ascii"))]
    legacy_symbols = [name for name in jni_symbols if name.startswith(LEGACY_JNI_PREFIX)]
    if not relocated_symbols:
        raise VerificationError("ARM64 library is missing exported relocated Xray gomobile JNI symbols")
    missing_jni = [name for name in REQUIRED_JNI_SYMBOLS if name not in relocated_symbols]
    if missing_jni:
        raise VerificationError("ARM64 library is missing required JNI exports: " + ", ".join(missing_jni))
    if legacy_symbols:
        raise VerificationError("ARM64 library exports legacy go.Seq JNI symbols: " + ", ".join(legacy_symbols[:5]))

    result = {
        "status": "PASS",
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "abi": "arm64-v8a",
        "elf_class": "ELF64",
        "elf_machine": "AArch64",
        "relocated_classes_verified": len(REQUIRED_CLASSES),
        "legacy_class_collisions": 0,
        "relocated_jni_prefix": EXPECTED_JNI_PREFIX.decode("ascii"),
        "relocated_jni_export_count": len(relocated_symbols),
        "required_jni_export_count": len(REQUIRED_JNI_SYMBOLS),
        "legacy_jni_export_count": len(legacy_symbols),
        "geo_assets": {"geoip.dat": len(geoip_bytes), "geosite.dat": len(geosite_bytes)},
        "scope": "structural/package/ABI verification; not Android runtime verification",
    }
    if provenance_path is not None:
        try:
            provenance = json.loads(Path(provenance_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise VerificationError(f"Unable to read Xray build provenance: {error}") from error
        expected = {
            "artifact": path.name,
            "artifact_size_bytes": path.stat().st_size,
            "artifact_sha256": result["sha256"],
            "gomobile_version": "v0.1.12",
            "go_version_pin": "1.27.0",
            "android_ndk_revision": "28.2.13676358",
            "target": "android/arm64",
            "android_api": 24,
            "java_package": "org.kingvpn.xray",
        }
        for key, value in expected.items():
            if provenance.get(key) != value:
                raise VerificationError(
                    f"Xray build provenance mismatch for {key}: "
                    f"expected {value!r}, received {provenance.get(key)!r}"
                )
        source_commit = provenance.get("xray_source_commit")
        if not isinstance(source_commit, str) or len(source_commit) != 40 or any(
            char not in "0123456789abcdef" for char in source_commit
        ):
            raise VerificationError("Xray build provenance has an invalid source commit")
        go_version = provenance.get("go_version")
        if not isinstance(go_version, str) or "go1.27.0" not in go_version:
            raise VerificationError("Xray build provenance has an unexpected Go toolchain")
        result["provenance_verified"] = True
        result["xray_source_commit"] = source_commit
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--provenance", type=Path, help="verify the adjacent pinned-build provenance JSON")
    args = parser.parse_args()
    result = verify_aar(args.aar, args.provenance)
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=2))
    else:
        print("PASS: Xray AAR structural and ARM64 ABI verification")
        for key, value in result.items():
            print(f"{key}: {value}")


if __name__ == "__main__":
    main()
