from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "build.yml"


class CiConcurrencyPolicyTest(unittest.TestCase):
    def test_each_run_attempt_has_an_isolated_non_cancelling_group(self):
        workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        matches = re.findall(
            r"(?m)^concurrency:\\s*\\n[ \\t]+group:[ \\t]*(.+)\\n"
            r"[ \\t]+cancel-in-progress:[ \\t]*(\\S+)[ \\t]*$",
            workflow,
        )
        self.assertEqual(len(matches), 1, "expected exactly one workflow concurrency policy")
        group, cancel_in_progress = matches[0]
        self.assertIn("github.run_id", group)
        self.assertIn("github.run_attempt", group)
        self.assertNotIn("github.ref", group)
        self.assertEqual(cancel_in_progress.lower(), "false")


if __name__ == "__main__":
    unittest.main()
