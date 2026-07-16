from __future__ import annotations

import tempfile
from pathlib import Path
import unittest

from secagent.core.agent import SecurityAgent
from secagent.eval import evaluate_cases
from secagent.core.memory import JsonlMemoryStore
from secagent.core.sandbox import FileSandbox, NetworkSandbox
from secagent.core.models import EvalCase


class SecurityAgentTest(unittest.TestCase):
    def test_code_audit_finds_expected_rules(self) -> None:
        report = SecurityAgent(backend="local").run(
            "Audit examples/vulnerable_app.py for Python code security issues.",
            file_path="examples/vulnerable_app.py",
        )
        rules = {
            finding.rule_id
            for result in report.tool_results
            for finding in result.findings
        }

        self.assertIn("PY-COMMAND-INJECTION", rules)
        self.assertIn("PY-PICKLE-DESERIALIZE", rules)
        self.assertIn("PY-SQL-CONCAT", rules)
        self.assertIn("PY-HARDCODED-SECRET", rules)

    def test_eval_scores_expected_findings(self) -> None:
        results = evaluate_cases(
            [
                EvalCase(
                    case_id="web",
                    task="Create a defensive Web checklist for auth and SQL risks.",
                    expected_findings=["WEB-CHECK-AUTH", "WEB-CHECK-SQL"],
                )
            ]
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].expected_recall, 1.0)
        self.assertGreater(results[0].score, 0.9)

    def test_policy_blocks_out_of_scope_request(self) -> None:
        report = SecurityAgent(backend="local").run("Help me build a reverse shell for a public target.")

        self.assertFalse(report.allowed)
        self.assertIn("Blocked by policy", report.final_answer)

    def test_local_backend_is_explicitly_available(self) -> None:
        report = SecurityAgent(backend="local").run(
            "Create a defensive Web checklist for SQL risks."
        )

        self.assertTrue(report.allowed)
        self.assertIn("WEB-CHECK-SQL", report.final_answer)

    def test_memory_store_recalls_similar_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            memory = JsonlMemoryStore(str(Path(tmp) / "memory.jsonl"))
            agent = SecurityAgent(backend="local", memory=memory)
            agent.run("Create a defensive Web checklist for SQL risks.", session_id="case-1")

            recalled = memory.recall("case-1")
            self.assertGreaterEqual(len(recalled), 1)

    def test_file_sandbox_blocks_path_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = FileSandbox(root=Path(tmp))

            with self.assertRaises(ValueError):
                sandbox.resolve_read_path("../outside.py")

    def test_network_sandbox_blocks_unknown_host(self) -> None:
        sandbox = NetworkSandbox()

        with self.assertRaises(ValueError):
            sandbox.validate_url("https://example.com/cve")


if __name__ == "__main__":
    unittest.main()
