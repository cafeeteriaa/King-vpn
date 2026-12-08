import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class TrafficRollbackValidationSourceTests(unittest.TestCase):
    def test_rollback_validates_both_config_trees_before_runtime_callback(self):
        source = (ROOT / 'lib/config_forgery_engine.dart').read_text()
        rollback = source.split('static Future<Map<String, dynamic>> rollback({', 1)[1]
        rollback = rollback.split('\n  }\n}', 1)[0]
        self.assertIn('jsonDecode(normalizedCurrent)', rollback)
        self.assertIn('jsonDecode(previous)', rollback)
        self.assertGreaterEqual(rollback.count('_validFullConfigTree('), 2)
        self.assertLess(rollback.index('_validFullConfigTree('), rollback.index('applyToRuntime(previous)'))

    def test_malformed_snapshot_fails_closed_without_runtime_application(self):
        source = (ROOT / 'test/config_forgery_transaction_test.dart').read_text()
        self.assertIn('refuses rollback for structurally invalid snapshot before runtime call', source)
        self.assertIn('refuses malformed rollback JSON before runtime call', source)
        self.assertIn('expect(called, isFalse)', source)


if __name__ == '__main__':
    unittest.main()
