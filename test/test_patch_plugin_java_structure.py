import ast
import re
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "patch_plugin.py"


def load_helper():
    tree = ast.parse(PATCHER.read_text(encoding="utf-8"), filename=str(PATCHER))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "ensure_disconnect_sync_closed"
    )
    namespace = {"re": re, "RuntimeError": RuntimeError, "open": open}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(PATCHER), "exec"), namespace)
    return namespace["ensure_disconnect_sync_closed"]


class DisconnectLockStructureTests(unittest.TestCase):
    def setUp(self):
        self.ensure = load_helper()
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "V2rayCoreManager.java"

    def tearDown(self):
        self.temp.cleanup()

    def apply_to(self, source):
        self.path.write_text(source, encoding="utf-8")
        self.ensure(self.path)
        return self.path.read_text(encoding="utf-8")

    def test_repairs_missing_method_close_after_synchronized_block(self):
        source = """class Manager {
    private void sendDisconnectedBroadCast() {
        synchronized (durationTimerLock) {
            if (countDownTimer != null) {
                countDownTimer.cancel();
                countDownTimer = null;
            }
            V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
            if (listener != null) {
                listener.publish();
            }
    }

    private String createNotificationChannelID(String appName) {
        return "channel";
    }
}
"""
        result = self.apply_to(source)
        self.assertRegex(result, r"listener\.publish\(\);\s*}\s*}\s*}\s*private String createNotificationChannelID")
        self.assertEqual(result.count("private String createNotificationChannelID"), 1)
        # Re-running the repair must preserve the now-balanced Java source.
        self.assertEqual(self.apply_to(result), result)
        self.assertEqual(result.count("private String createNotificationChannelID"), 1)

    def test_accepts_already_balanced_method_without_changing_it(self):
        source = """class Manager {
    private void sendDisconnectedBroadCast() {
        synchronized (durationTimerLock) {
            countDownTimer.cancel();
            countDownTimer = null;
            V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
        }
    }

    private String createNotificationChannelID(String name) { return "x"; }
}
"""
        result = self.apply_to(source)
        self.assertEqual(result, source)

    def test_ignores_braces_inside_comments_and_string_literals(self):
        source = """class Manager {
    private void sendDisconnectedBroadCast() {
        synchronized (durationTimerLock) {
            String marker = "}";
            /* { ignored } */
            // } ignored
            countDownTimer.cancel();
            countDownTimer = null;
            V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
        }
    }
    private String createNotificationChannelID(String name) { return "{"; }
}
"""
        result = self.apply_to(source)
        self.assertEqual(result, source)

    def test_rejects_missing_lock_or_wrong_cancellation_order(self):
        no_lock = """class Manager {
    private void sendDisconnectedBroadCast() {
        V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
    }
    private String createNotificationChannelID(String name) { return "x"; }
}
"""
        with self.assertRaisesRegex(RuntimeError, "not protected"):
            self.apply_to(no_lock)
        wrong_order = """class Manager {
    private void sendDisconnectedBroadCast() {
        synchronized (durationTimerLock) {
            V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
            countDownTimer.cancel();
            countDownTimer = null;
        }
    }
    private String createNotificationChannelID(String name) { return "x"; }
}
"""
        with self.assertRaisesRegex(RuntimeError, "must precede"):
            self.apply_to(wrong_order)


if __name__ == "__main__":
    unittest.main()
