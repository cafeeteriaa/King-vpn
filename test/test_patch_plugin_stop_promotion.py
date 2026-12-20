import ast
import tempfile
import unittest
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "patch_plugin.py"


def load_helper():
    tree = ast.parse(PATCHER.read_text(encoding="utf-8"), filename=str(PATCHER))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "ensure_stop_promotion"
    )
    namespace = {"re": re, "RuntimeError": RuntimeError, "Path": Path}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(PATCHER), "exec"), namespace)
    return namespace["ensure_stop_promotion"]


class StopPromotionPatchTests(unittest.TestCase):
    def setUp(self):
        self.patch = load_helper()
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "V2rayVPNService.java"

    def tearDown(self):
        self.temp.cleanup()

    def apply_to(self, source):
        self.path.write_text(source, encoding="utf-8")
        self.patch(self.path, "VPN")
        return self.path.read_text(encoding="utf-8")

    def test_inserts_promotion_when_missing(self):
        result = self.apply_to(
            '    } else if (startCommand.equals(AppConfigs.V2RAY_SERVICE_COMMANDS.STOP_SERVICE)) {\n'
            '        V2rayCoreManager.getInstance().stopCore();\n'
            '    }\n'
        )
        self.assertEqual(result.count("promoteForStop(this);"), 1)
        self.assertLess(result.index("promoteForStop(this);"), result.index("stopCore();"))

    def test_accepts_existing_promotion_and_is_idempotent(self):
        source = (
            '        } else if (startCommand.equals(AppConfigs.V2RAY_SERVICE_COMMANDS.STOP_SERVICE)) {\n'
            '            // Existing owner call\n'
            '            V2rayCoreManager.getInstance().promoteForStop(this);\n'
            '            V2rayCoreManager.getInstance().stopCore();\n'
            '        }\n'
        )
        self.assertEqual(self.apply_to(source), source)

    def test_preserves_existing_fix_comment_and_indentation(self):
        result = self.apply_to(
            '        } else if (startCommand.equals(AppConfigs.V2RAY_SERVICE_COMMANDS.STOP_SERVICE)) {\n'
            '            // FIX #86: already documented\n'
            '            V2rayCoreManager.getInstance().stopCore();\n'
            '        }\n'
        )
        self.assertEqual(result.count("FIX #86"), 2)
        self.assertEqual(result.count("promoteForStop(this);"), 1)

    def test_rejects_missing_stop_core(self):
        with self.assertRaisesRegex(RuntimeError, "no stopCore call"):
            self.apply_to(
                '        } else if (startCommand.equals(AppConfigs.V2RAY_SERVICE_COMMANDS.STOP_SERVICE)) {\n'
                '            return START_NOT_STICKY;\n'
                '        }\n'
            )

    def test_rejects_ambiguous_duplicate_stop_branches(self):
        branch = (
            '        } else if (startCommand.equals(AppConfigs.V2RAY_SERVICE_COMMANDS.STOP_SERVICE)) {\n'
            '            V2rayCoreManager.getInstance().stopCore();\n'
            '        }\n'
        )
        with self.assertRaisesRegex(RuntimeError, "expected one branch"):
            self.apply_to(branch + branch)



def load_core_helper():
    tree = ast.parse(PATCHER.read_text(encoding="utf-8"), filename=str(PATCHER))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "ensure_promote_for_stop_helper"
    )
    namespace = {"RuntimeError": RuntimeError, "Path": Path}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(PATCHER), "exec"), namespace)
    return namespace["ensure_promote_for_stop_helper"]


class CorePromotionHelperPatchTests(unittest.TestCase):
    def setUp(self):
        self.patch = load_core_helper()
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "V2rayCoreManager.java"

    def tearDown(self):
        self.temp.cleanup()

    def apply_to(self, source):
        self.path.write_text(source, encoding="utf-8")
        self.patch(self.path)
        return self.path.read_text(encoding="utf-8")

    def test_inserts_helper_when_absent(self):
        result = self.apply_to("    public boolean isV2rayCoreRunning() { return false; }\n")
        self.assertEqual(result.count('private static final String STOP_CHANNEL_ID = "king_vpn_stop";'), 1)
        self.assertEqual(result.count("promoteForStop(Service service)"), 1)
        self.assertIn("service.startForeground(NOTIFICATION_ID, n);", result)

    def test_accepts_existing_void_helper_without_duplication(self):
        source = """private static final String STOP_CHANNEL_ID = "king_vpn_stop";
public void promoteForStop(Service service) {
    Notification n = new NotificationCompat.Builder(service, STOP_CHANNEL_ID).build();
    service.startForeground(NOTIFICATION_ID, n);
}
public boolean isV2rayCoreRunning() { return false; }
"""
        self.assertEqual(self.apply_to(source), source)

    def test_accepts_existing_boolean_helper_without_duplication(self):
        source = """private static final String STOP_CHANNEL_ID = "king_vpn_stop";
public boolean promoteForStop(Service service) {
    Notification n = new NotificationCompat.Builder(service, STOP_CHANNEL_ID).build();
    service.startForeground(NOTIFICATION_ID, n);
    return true;
}
public boolean isV2rayCoreRunning() { return false; }
"""
        self.assertEqual(self.apply_to(source), source)

    def test_rejects_duplicate_or_partial_helper_declarations(self):
        source = """private static final String STOP_CHANNEL_ID = "king_vpn_stop";
public void promoteForStop(Service service) {
    service.startForeground(NOTIFICATION_ID, n);
}
public boolean promoteForStop(Service service) {
    service.startForeground(NOTIFICATION_ID, n);
}
public boolean isV2rayCoreRunning() { return false; }
"""
        with self.assertRaisesRegex(RuntimeError, "inconsistent declarations"):
            self.apply_to(source)


if __name__ == "__main__":
    unittest.main()


def load_disconnect_method_closure_helper():
    tree = ast.parse(PATCHER.read_text(encoding="utf-8"), filename=str(PATCHER))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "ensure_disconnect_timer_method_closed"
    )
    namespace = {"Path": Path, "re": re, "RuntimeError": RuntimeError}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(PATCHER), "exec"), namespace)
    return namespace["ensure_disconnect_timer_method_closed"]


class DisconnectMethodClosurePatchTests(unittest.TestCase):
    def setUp(self):
        self.patch = load_disconnect_method_closure_helper()
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "V2rayCoreManager.java"

    def tearDown(self):
        self.temp.cleanup()

    def apply_to(self, source):
        self.path.write_text(source, encoding="utf-8")
        self.patch(self.path)
        return self.path.read_text(encoding="utf-8")

    def test_restores_missing_enclosing_method_brace(self):
        source = """private void sendDisconnectedBroadCast() {
    synchronized (durationTimerLock) {
        if (countDownTimer != null) {
            countDownTimer.cancel();
        }
        V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
    }
    private String createNotificationChannelID(String appName) {
        return appName;
    }
}
"""
        result = self.apply_to(source)
        self.assertIn(
            "        V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;\n"
            "    }\n"
            "    }\n"
            "    private String createNotificationChannelID",
            result,
        )

    def test_balanced_method_is_unchanged(self):
        source = """private void sendDisconnectedBroadCast() {
    synchronized (durationTimerLock) {
        V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
    }
}
    private String createNotificationChannelID(String appName) {
        return appName;
    }
"""
        self.assertEqual(self.apply_to(source), source)

    def test_rejects_missing_timer_lock(self):
        source = """private void sendDisconnectedBroadCast() {
    V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
}
    private String createNotificationChannelID(String appName) {
        return appName;
    }
"""
        with self.assertRaisesRegex(RuntimeError, "timer lock is missing"):
            self.apply_to(source)

    def test_rejects_more_than_one_missing_brace(self):
        source = """private void sendDisconnectedBroadCast() {
    synchronized (durationTimerLock) {
        if (countDownTimer != null) {
            countDownTimer.cancel();
        }
        V2RAY_STATE = AppConfigs.V2RAY_STATES.V2RAY_DISCONNECTED;
    private String createNotificationChannelID(String appName) {
        return appName;
    }
"""
        with self.assertRaisesRegex(RuntimeError, "brace imbalance"):
            self.apply_to(source)


