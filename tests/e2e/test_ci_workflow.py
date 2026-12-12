"""Check the workflow assumptions of Verus Theorem 57 and the proof guard."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"


class TestCIWorkflow(unittest.TestCase):
    def setUp(self) -> None:
        self.source = WORKFLOW.read_text(encoding="utf-8")
        self.workflow = yaml.safe_load(self.source)

    def test_triggers_and_permissions(self) -> None:
        self.assertEqual(
            self.workflow["on"],
            {"pull_request": None, "push": {"branches": ["main"]}},
        )
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertNotIn("secrets.", self.source)

    def test_theorem_57_both_jobs_and_all_checks_are_mandatory(self) -> None:
        checks = {
            "rust": {
                "cargo clippy --locked --all-targets -- -D warnings",
                "cargo test --locked",
                "python3 tests/e2e/test_ci_workflow.py",
                "python3 tests/e2e/test_fly_deploy_script.py",
                "python3 tests/e2e/test_origins_extractor.py",
                "python3 tests/e2e/test_wish_autofill.py",
                "python3 tests/e2e/test_e2e_full.py",
                "python3 tests/e2e/test_pqc_encryption.py",
                "python3 tests/e2e/test_mail_grouping.py",
                "$RUNNER_TEMP/dialogs/bin/python tests/e2e/test_webkit_dialogs.py",
            },
            "formal": {"./scripts/verify_formal.sh"},
        }
        jobs = self.workflow["jobs"]
        self.assertEqual(jobs.keys(), checks.keys())
        proofs = (ROOT / "formal/gift_protocol_proofs.rs").read_text(encoding="utf-8")
        theorem = re.search(
            r"pub proof fn theorem_57_ci_requires_all_steps\s*\(([^)]*)\)", proofs
        )
        self.assertIsNotNone(theorem)
        modeled_jobs = re.findall(r"(\w+):\s*Seq<Outcome>", theorem.group(1))
        self.assertCountEqual(modeled_jobs, jobs)
        for name, commands in checks.items():
            with self.subTest(job=name):
                job = jobs[name]
                self.assertNotIn("needs", job)
                self.assertNotIn("permissions", job)
                for item in [job, *job["steps"]]:
                    self.assertNotIn("if", item)
                    self.assertNotIn("continue-on-error", item)
                runs = {step.get("run") for step in job["steps"]}
                self.assertFalse(commands - runs, f"Missing checks: {commands - runs}")
                for step in job["steps"]:
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertIs(step["with"]["persist-credentials"], False)

    def test_proof_guard_rejects_early_shortcut_in_large_file(self) -> None:
        # Exceed the pipe buffer to expose early grep termination under pipefail.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            script = root / "scripts/verify_formal.sh"
            shutil.copy(ROOT / "scripts/verify_formal.sh", script)
            sources = (
                root / "formal/gift_protocol_proofs.rs",
                root / "src/domain/mail_policy.rs",
                root / "src/adapters/outbound/scraper/image_policy.rs",
                root / "src/adapters/outbound/scraper/catalog_policy.rs",
            )
            for source in sources:
                source.parent.mkdir(parents=True, exist_ok=True)
                source.touch()
            verifier = shutil.which("true")
            self.assertIsNotNone(verifier)
            for source in sources:
                with self.subTest(source=source.name):
                    source.write_text("assume(false);\n" + "assert(true);\n" * 100_000)
                    result = subprocess.run(
                        [script],
                        env={**os.environ, "VERUS_BIN": verifier},
                        capture_output=True,
                        text=True,
                    )
                    source.write_text("")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("forbidden shortcut", result.stderr)


if __name__ == "__main__":
    unittest.main()
