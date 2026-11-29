import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class GitHubActionsRunRetentionTests(unittest.TestCase):
    def test_each_workflow_invocation_runs_without_auto_cancellation(self):
        workflow = (ROOT / ".github" / "workflows" / "build.yml").read_text(
            encoding="utf-8"
        )
        match = re.search(
            r"(?ms)^concurrency:\\s*\\n(?P<body>.*?)(?=^permissions:)",
            workflow,
        )
        self.assertIsNotNone(match, "workflow concurrency policy must stay explicit")
        policy = match.group("body")
        self.assertRegex(
            policy,
            r"(?m)^\\s*group:\\s*android-\\$\\{\\{\\s*github\\.run_id\\s*\\}\\}\\s*$",
        )
        self.assertRegex(policy, r"(?m)^\\s*cancel-in-progress:\\s*false\\s*$")
        self.assertNotRegex(policy, r"(?m)^\\s*cancel-in-progress:\\s*true\\s*$")


if __name__ == "__main__":
    unittest.main()
