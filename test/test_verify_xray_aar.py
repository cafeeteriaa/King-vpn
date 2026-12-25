"""Regression tests for Xray AAR package isolation and ARM64 ABI verification."""
from __future__ import annotations

import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.verify_xray_aar import VerificationError, verify_aar


REQUIRED_CLASSES = (
    "org/kingvpn/xray/go/Seq.class",
    "org/kingvpn/xray/libv2ray/Libv2ray.class",
    "org/kingvpn/xray/libv2ray/CoreController.class",
    "org/kingvpn/xray/libv2ray/CoreCallbackHandler.class",
    "org/kingvpn/xray/libv2ray/DialerController.class",
    "org/kingvpn/xray/libv2ray/ProcessFinder.class",
)
REQUIRED_JNI_SYMBOLS = (
    "Java_org_kingvpn_xray_go_Seq_init",
    "Java_org_kingvpn_xray_go_Seq_destroyRef",
    "Java_org_kingvpn_xray_go_Seq_incGoRef",
    "Java_org_kingvpn_xray_go_Seq_setContext",
)
RELOCATED_JNI = REQUIRED_JNI_SYMBOLS[0]


def make_elf(machine: int = 183, symbols: tuple[str, ...] = REQUIRED_JNI_SYMBOLS,
             embedded: bytes = b"", include_nobits: bool = False,
             malformed_dynsym: bool = False) -> bytes:
    """Build a minimal ELF64 image with a real .dynsym and string table."""
    dynstr = bytearray(b"\0")
    symbol_name_offsets = []
    for symbol in symbols:
        symbol_name_offsets.append(len(dynstr))
        dynstr.extend(symbol.encode("ascii") + b"\0")

    dynsym = bytearray(24)  # mandatory null symbol
    for name_offset in symbol_name_offsets:
        dynsym.extend(struct.pack("<IBBHQQ", name_offset, 0x12, 0, 1, 0x1000, 16))

    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0" + (b".bss\0" if include_nobits else b"")
    dynstr_offset = 64
    dynsym_offset = (dynstr_offset + len(dynstr) + 7) & ~7
    shstr_offset = dynsym_offset + len(dynsym)
    section_offset = (shstr_offset + len(shstr) + 7) & ~7
    section_count = 5 if include_nobits else 4
    total_size = section_offset + section_count * 64
    data = bytearray(total_size + len(embedded))
    data[:7] = bytes((0x7f, 0x45, 0x4c, 0x46, 2, 1, 1))
    struct.pack_into("<H", data, 16, 3)  # ET_DYN
    struct.pack_into("<H", data, 18, machine)
    struct.pack_into("<I", data, 20, 1)
    struct.pack_into("<Q", data, 40, section_offset)
    struct.pack_into("<H", data, 52, 64)
    struct.pack_into("<H", data, 58, 64)
    struct.pack_into("<H", data, 60, section_count)
    struct.pack_into("<H", data, 62, 3)
    data[dynstr_offset:dynstr_offset + len(dynstr)] = dynstr
    data[dynsym_offset:dynsym_offset + len(dynsym)] = dynsym
    data[shstr_offset:shstr_offset + len(shstr)] = shstr
    if embedded:
        data[total_size:] = embedded

    def section(index: int, name: bytes, kind: int, offset: int, size: int,
                link: int = 0, info: int = 0, alignment: int = 1, entry_size: int = 0):
        base = section_offset + index * 64
        name_offset = shstr.index(name)
        struct.pack_into("<IIQQQQIIQQ", data, base, name_offset, kind, 0, 0,
                         offset, size, link, info, alignment, entry_size)

    section(1, b".dynsym", 11, dynsym_offset, len(dynsym), 2, 1, 8, 24)
    section(2, b".dynstr", 3, dynstr_offset, len(dynstr))
    section(3, b".shstrtab", 3, shstr_offset, len(shstr))
    if include_nobits:
        section(4, b".bss", 8, total_size + 0x1000, 0x1000)
    if malformed_dynsym:
        section(1, b".dynsym", 11, len(data) + 0x100, len(dynsym), 2, 1, 8, 24)
    return bytes(data)


def make_aar(path: Path, *, classes: tuple[str, ...] = REQUIRED_CLASSES,
             machine: int = 183, symbols: tuple[str, ...] = REQUIRED_JNI_SYMBOLS,
             embedded: bytes = b"", include_geo: bool = True,
             include_nobits: bool = False, malformed_dynsym: bool = False) -> None:
    class_buffer = io.BytesIO()
    with zipfile.ZipFile(class_buffer, "w") as jar:
        for name in classes:
            jar.writestr(name, b"compiled-class-placeholder")
    with zipfile.ZipFile(path, "w") as aar:
        aar.writestr("AndroidManifest.xml", b"<manifest/>")
        aar.writestr("classes.jar", class_buffer.getvalue())
        if include_geo:
            aar.writestr("assets/geoip.dat", b"geoip")
            aar.writestr("assets/geosite.dat", b"geosite")
        aar.writestr("jni/arm64-v8a/libgojni.so", make_elf(machine, symbols, embedded, include_nobits, malformed_dynsym))


class XrayAarVerificationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.aar = self.root / "libv2ray.aar"

    def tearDown(self):
        self.temp.cleanup()

    def test_accepts_relocated_arm64_xray_aar(self):
        make_aar(self.aar)
        result = verify_aar(self.aar)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["abi"], "arm64-v8a")
        self.assertEqual(result["elf_machine"], "AArch64")
        self.assertEqual(result["relocated_classes_verified"], 6)
        self.assertEqual(result["legacy_class_collisions"], 0)
        self.assertEqual(result["relocated_jni_export_count"], 4)
        self.assertEqual(result["required_jni_export_count"], 4)
        self.assertEqual(result["legacy_jni_export_count"], 0)
        self.assertEqual(len(result["sha256"]), 64)

    def test_verifies_pinned_build_provenance_against_artifact_bytes(self):
        make_aar(self.aar)
        import hashlib
        import json
        provenance = self.root / "xray-build-provenance.json"
        provenance.write_text(json.dumps({
            "artifact": self.aar.name,
            "artifact_size_bytes": self.aar.stat().st_size,
            "artifact_sha256": hashlib.sha256(self.aar.read_bytes()).hexdigest(),
            "xray_source_commit": "d0c6c4ae1b09c912070c8288bd0dbcc2e492ac29",
            "gomobile_version": "v0.1.12",
            "go_version": "go version go1.27.0 linux/amd64",
            "go_version_pin": "1.27.0",
            "android_ndk_revision": "28.2.13676358",
            "target": "android/arm64",
            "android_api": 24,
            "java_package": "org.kingvpn.xray",
        }), encoding="utf-8")
        result = verify_aar(self.aar, provenance)
        self.assertTrue(result["provenance_verified"])
        self.assertEqual(result["xray_source_commit"], "d0c6c4ae1b09c912070c8288bd0dbcc2e492ac29")

    def test_rejects_provenance_for_different_artifact(self):
        make_aar(self.aar)
        provenance = self.root / "xray-build-provenance.json"
        provenance.write_text('{"artifact": "other.aar"}', encoding="utf-8")
        with self.assertRaisesRegex(VerificationError, "provenance mismatch for artifact"):
            verify_aar(self.aar, provenance)

    def test_accepts_nobits_section_without_file_backing(self):
        make_aar(self.aar, include_nobits=True)
        result = verify_aar(self.aar)
        self.assertEqual(result["status"], "PASS")

    def test_rejects_file_backed_section_outside_library(self):
        make_aar(self.aar, malformed_dynsym=True)
        with self.assertRaisesRegex(VerificationError, "ELF section extends beyond the library"):
            verify_aar(self.aar)

    def test_rejects_missing_relocated_java_class(self):
        make_aar(self.aar, classes=REQUIRED_CLASSES[:-1])
        with self.assertRaisesRegex(VerificationError, "missing relocated Xray classes"):
            verify_aar(self.aar)

    def test_rejects_legacy_gomobile_class_collision(self):
        make_aar(self.aar, classes=REQUIRED_CLASSES + ("go/Seq.class",))
        with self.assertRaisesRegex(VerificationError, "unrelocated gomobile classes"):
            verify_aar(self.aar)

    def test_rejects_non_arm64_elf_machine(self):
        make_aar(self.aar, machine=62)
        with self.assertRaisesRegex(VerificationError, "expected AArch64"):
            verify_aar(self.aar)

    def test_rejects_missing_relocated_jni_export(self):
        make_aar(self.aar, symbols=("Java_org_kingvpn_xray_go_Seq_unexpected",))
        with self.assertRaisesRegex(VerificationError, "missing required JNI exports"):
            verify_aar(self.aar)

    def test_rejects_missing_context_set_context_jni_export(self):
        make_aar(self.aar, symbols=REQUIRED_JNI_SYMBOLS[:-1])
        with self.assertRaisesRegex(VerificationError, "Java_org_kingvpn_xray_go_Seq_setContext"):
            verify_aar(self.aar)

    def test_rejects_legacy_jni_export(self):
        make_aar(self.aar, symbols=REQUIRED_JNI_SYMBOLS + ("Java_go_Seq_setContext",))
        with self.assertRaisesRegex(VerificationError, "exports legacy go.Seq JNI symbols"):
            verify_aar(self.aar)

    def test_ignores_legacy_text_that_is_not_an_exported_symbol(self):
        make_aar(self.aar, embedded=b"debug-string:Java_go_Seq_not_a_symbol")
        result = verify_aar(self.aar)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["legacy_jni_export_count"], 0)

    def test_rejects_missing_geo_assets(self):
        make_aar(self.aar, include_geo=False)
        with self.assertRaisesRegex(VerificationError, "missing required entries"):
            verify_aar(self.aar)

    def test_rejects_corrupt_archive(self):
        self.aar.write_bytes(b"not-a-zip")
        with self.assertRaises(VerificationError):
            verify_aar(self.aar)

    def test_rejects_empty_artifact(self):
        self.aar.write_bytes(b"")
        with self.assertRaisesRegex(VerificationError, "missing or empty"):
            verify_aar(self.aar)


if __name__ == "__main__":
    unittest.main()
