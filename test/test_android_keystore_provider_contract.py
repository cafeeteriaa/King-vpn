import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class AndroidKeystoreProviderContract(unittest.TestCase):
    def test_provider_uses_android_keystore_aes_gcm(self):
        source = (ROOT / "android_src/KingAndroidKeystoreProvider.java").read_text(encoding="utf-8")
        self.assertIn('"AndroidKeyStore"', source)
        self.assertIn("KeyProperties.BLOCK_MODE_GCM", source)
        self.assertIn("KeyProperties.ENCRYPTION_PADDING_NONE", source)
        self.assertIn(".setKeySize(256)", source)
        self.assertIn("KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT", source)
        self.assertIn("private static final Object KEY_LOCK", source)
        self.assertIn("synchronized (KEY_LOCK)", source)
        self.assertNotIn("SharedPreferences", source)
        self.assertNotIn("FileOutputStream", source)

    def test_service_uses_secure_store_without_plaintext_fallback(self):
        service = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")
        self.assertIn("KingSecureRegistryStore.open(", service)
        self.assertIn("store.save()", service)
        self.assertNotIn("selectionOwner.registry().save(", service)


if __name__ == "__main__":
    unittest.main()
