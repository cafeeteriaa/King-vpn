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
LEGACY_JNI_PREFIX = b"Java_go_Seq_"


class VerificationError(RuntimeError):
    """Raised when an AAR violates the pinned Xray packaging contract."""


def verify_aar(path: Path) -> dict[str, object]:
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
    if EXPECTED_JNI_PREFIX not in native_bytes:
        raise VerificationError("ARM64 library is missing relocated Xray gomobile JNI symbols")
    if LEGACY_JNI_PREFIX in native_bytes:
        raise VerificationError("ARM64 library still exports legacy go.Seq JNI symbol prefix")

    return {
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
        "geo_assets": {"geoip.dat": len(geoip_bytes), "geosite.dat": len(geosite_bytes)},
        "scope": "structural/package/ABI verification; not Android runtime verification",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path)
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args()
    result = verify_aar(args.aar)
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=2))
    else:
        print("PASS: Xray AAR structural and ARM64 ABI verification")
        for key, value in result.items():
            print(f"{key}: {value}")


if __name__ == "__main__":
    main()
