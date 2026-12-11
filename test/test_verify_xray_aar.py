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


def make_elf(machine: int = 183, jni_prefix: bytes = b"Java_org_kingvpn_xray_go_Seq_") -> bytes:
    data = bytearray(96)
    data[:7] = bytes((0x7f, 0x45, 0x4c, 0x46, 2, 1, 1))
    struct.pack_into("<H", data, 18, machine)
    data[48:48 + len(jni_prefix)] = jni_prefix
    return bytes(data)


def make_aar(path: Path, *, classes: tuple[str, ...] = REQUIRED_CLASSES,
             machine: int = 183, jni_prefix: bytes = b"Java_org_kingvpn_xray_go_Seq_",
             include_geo: bool = True) -> None:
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
        aar.writestr("jni/arm64-v8a/libgojni.so", make_elf(machine, jni_prefix))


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
        self.assertEqual(len(result["sha256"]), 64)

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

    def test_rejects_unrelocated_jni_symbols(self):
        make_aar(self.aar, jni_prefix=b"Java_go_Seq_")
        with self.assertRaisesRegex(VerificationError, "missing relocated Xray gomobile JNI"):
            verify_aar(self.aar)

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
