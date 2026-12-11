#!/usr/bin/env python3
"""Automated test suite for Fly.io deployment infrastructure and scripts/deploy_fly.sh.

Exercises:
  1. --help output & exit status
  2. --check-env missing vs. present secrets (asserting zero secret leakage)
  3. --dry-run command planning (asserting flyctl is NEVER invoked & zero secret leakage)
  4. First-time full deploy via mock flyctl + live local /api/health endpoint (with retry!):
     - verifies generated temporary fly.toml has target app, primary_region, initial_size
     - verifies deploy does NOT pass invalid --primary-region flag
     - verifies temporary fly.toml is cleaned up on exit
     - verifies secrets are staged via `secrets import --stage` over stdin (NEVER in argv!)
  5. First-time deploy with --skip-health-check & custom --redirect-uri
  6. Idempotent re-deploy when app & volume already exist (skips apps create & volumes create)
  7. Cross-region split-brain protection: active apfa_data volume in another region ABORTS cleanly
  8. Destroyed apfa_data volume(s) still allow fresh volume creation
  9. `flyctl volumes list` error ABORTS immediately (never silently creates duplicate volume)
 10. Embedded newline/CR rejection in secrets (zero secret leakage)
 11. Strict input validation (app names, regions, orgs incl. trailing hyphen, volume sizes,
     redirect URIs, health-check retry env vars, shell metacharacters, unknown/incomplete flags)
 12. Missing secret rejection on real deploy (before invoking flyctl)
 13. Static security & configuration checks on fly-deploy.yml (SHA pinning, timeout, summary guard,
     optional Resend secret forwarding without echoing), fly.toml (auto_extend_size_limit),
     Dockerfile (root:root /app), and docker-entrypoint.sh (chown -RP)
 14. Optional Resend email env vars (RESEND_API_KEY, MAIL_FROM, MAIL_REPLY_TO, APP_PUBLIC_URL):
     - --check-env reports NOT SET (optional) when omitted and SET when configured (zero leakage)
     - --dry-run notes whether optional Resend secrets will be staged (redacted, zero leakage)
     - Real deploy stages optional Resend secrets via stdin only when explicitly set (omitting
       unset APP_PUBLIC_URL so src/config.rs derives it from GOOGLE_REDIRECT_URI or FLY_APP_NAME)
     - Embedded newline/CR in optional mail vars is rejected before invoking flyctl
"""

from __future__ import annotations

import http.server
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SCRIPT = REPO_ROOT / "scripts" / "deploy_fly.sh"
WORKFLOW_FILE = REPO_ROOT / ".github" / "workflows" / "fly-deploy.yml"
FLY_TOML = REPO_ROOT / "fly.toml"
DOCKERFILE = REPO_ROOT / "Dockerfile"
ENTRYPOINT = REPO_ROOT / "docker-entrypoint.sh"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
SVG_BADGE = REPO_ROOT / "static" / "assets" / "deploy-to-fly.svg"

TEST_FLY_TOKEN = "test-fly-api-token-placeholder-987654"
TEST_GOOGLE_CLIENT_ID = "test-oauth-client-id-placeholder-123456"
TEST_GOOGLE_CLIENT_SECRET = "test-oauth-client-secret-placeholder-xyz"
TEST_RESEND_API_KEY = "fake-test-resend-key-for-unit-test"
TEST_MAIL_FROM = "A Present For All <gifts@example.invalid>"
TEST_MAIL_REPLY_TO = "reply@example.invalid"
TEST_APP_PUBLIC_URL = "https://gifts.example.invalid"
ALL_SECRETS = (
    TEST_FLY_TOKEN,
    TEST_GOOGLE_CLIENT_ID,
    TEST_GOOGLE_CLIENT_SECRET,
    TEST_RESEND_API_KEY,
)

MOCK_FLYCTL_SCRIPT = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

log_file = Path(os.environ["MOCK_FLYCTL_LOG"])
argv = sys.argv[1:]
stdin_data = ""
if len(argv) >= 2 and argv[0] == "secrets" and argv[1] == "import":
    stdin_data = sys.stdin.read()

config_contents = None
config_mode = None
if argv and argv[0] == "deploy" and "--config" in argv:
    idx = argv.index("--config")
    if idx + 1 < len(argv):
        cfg_path = Path(argv[idx + 1])
        if cfg_path.is_file():
            config_contents = cfg_path.read_text(encoding="utf-8")
            config_mode = cfg_path.stat().st_mode & 0o777

record = {
    "argv": argv,
    "cwd": os.getcwd(),
    "stdin": stdin_data,
    "config_contents": config_contents,
    "config_mode": config_mode,
    "inherited_keys": [k for k in ("PQ_MASTER_KEY", "PQ_PREVIOUS_MASTER_KEY") if k in os.environ],
}
with log_file.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\n")

if not argv:
    sys.exit(1)

cmd = argv[0]

if cmd == "status":
    if os.environ.get("MOCK_APP_EXISTS", "false").lower() == "true":
        print(json.dumps({"Name": "mock-app", "Status": "deployed"}))
        sys.exit(0)
    sys.stderr.write("Error: Could not find App\n")
    sys.exit(1)

if cmd == "apps" and len(argv) >= 2 and argv[1] == "create":
    print("New app created")
    sys.exit(0)

if cmd == "volumes" and len(argv) >= 2 and argv[1] == "list":
    if os.environ.get("MOCK_VOLUMES_FAIL", "false").lower() == "true":
        sys.stderr.write("Error: unauthorized API request while listing volumes\n")
        sys.exit(1)
    volumes_raw = os.environ.get("MOCK_VOLUMES_JSON", "[]")
    print(volumes_raw)
    sys.exit(0)

if cmd == "volumes" and len(argv) >= 2 and argv[1] == "create":
    print(json.dumps({"id": "vol_mock123", "name": "apfa_data", "state": "created"}))
    sys.exit(0)

if cmd == "secrets" and len(argv) >= 2 and argv[1] == "import":
    print("Secrets are staged for the first deployment")
    sys.exit(0)

if cmd == "deploy":
    if "--primary-region" in argv:
        sys.stderr.write("Error: unknown flag: --primary-region\n")
        sys.exit(1)
    print("--> Building image done")
    print("Visit your newly deployed app")
    sys.exit(0)

sys.stderr.write(f"Unexpected mock flyctl invocation: {argv}\n")
sys.exit(1)
"""


class FlakyHealthServer:
    """Local HTTP server that fails `fail_first_n` times before returning 200 OK."""

    def __init__(self, fail_first_n: int = 0) -> None:
        self.fail_first_n = fail_first_n
        self.requests_received = 0
        self._lock = threading.Lock()
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> "FlakyHealthServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/api/health":
                    self.send_response(404)
                    self.end_headers()
                    return
                with parent._lock:
                    parent.requests_received += 1
                    count = parent.requests_received
                if count <= parent.fail_first_n:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"status":"starting"}')
                else:
                    body = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}/api/health"

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


class TestFlyDeployScript(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="apfa_fly_test_")
        self.tmp_path = Path(self._tmpdir.name)
        self.mock_flyctl = self.tmp_path / "flyctl"
        self.mock_flyctl.write_text(MOCK_FLYCTL_SCRIPT, encoding="utf-8")
        self.mock_flyctl.chmod(self.mock_flyctl.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.log_file = self.tmp_path / "flyctl_calls.jsonl"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _base_env(self, include_secrets: bool = True, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.tmp_path),
            "TMPDIR": str(self.tmp_path),
            "FLYCTL_BIN": str(self.mock_flyctl),
            "MOCK_FLYCTL_LOG": str(self.log_file),
            "HEALTH_CHECK_MAX_ATTEMPTS": "3",
            "HEALTH_CHECK_INTERVAL_SECS": "1",
        }
        if include_secrets:
            env["FLY_API_TOKEN"] = TEST_FLY_TOKEN
            env["GOOGLE_CLIENT_ID"] = TEST_GOOGLE_CLIENT_ID
            env["GOOGLE_CLIENT_SECRET"] = TEST_GOOGLE_CLIENT_SECRET
        if extra:
            env.update(extra)
        return env

    def _run(
        self,
        args: List[str],
        *,
        include_secrets: bool = True,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Tuple[subprocess.CompletedProcess[str], List[Dict[str, Any]]]:
        proc = subprocess.run(
            [str(DEPLOY_SCRIPT), *args],
            cwd=str(REPO_ROOT),
            env=self._base_env(include_secrets=include_secrets, extra=extra_env),
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        records: List[Dict[str, Any]] = []
        if self.log_file.exists():
            for line in self.log_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    records.append(json.loads(line))
        return proc, records

    def _assert_no_secrets_leaked(
        self,
        proc: subprocess.CompletedProcess[str],
        records: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        combined = proc.stdout + "\n" + proc.stderr
        for secret in ALL_SECRETS:
            self.assertNotIn(secret, combined, "Secret value leaked into stdout/stderr!")
        if records:
            for rec in records:
                argv_joined = " ".join(rec["argv"])
                for secret in ALL_SECRETS:
                    self.assertNotIn(secret, argv_joined, "Secret value exposed in flyctl CLI argv!")

    def test_help_flag(self) -> None:
        proc, records = self._run(["--help"], include_secrets=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Usage: ./scripts/deploy_fly.sh", proc.stdout)
        self.assertEqual(records, [])

    def test_check_env_missing_secrets_fails_cleanly(self) -> None:
        proc, records = self._run(["--app", "my-gift-app", "--region", "mad", "--check-env"], include_secrets=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FLY_API_TOKEN:", proc.stdout)
        self.assertIn("MISSING", proc.stdout)
        self.assertEqual(records, [])
        self._assert_no_secrets_leaked(proc, records)

        proc2, records2 = self._run(
            ["--app", "my-gift-app", "--region", "mad", "--check-env"],
            include_secrets=False,
            extra_env={
                "FLY_API_TOKEN": TEST_FLY_TOKEN,
                "GOOGLE_CLIENT_ID": TEST_GOOGLE_CLIENT_ID,
            },
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("SET", proc2.stdout)
        self.assertIn("MISSING", proc2.stdout)
        self.assertEqual(records2, [])
        self._assert_no_secrets_leaked(proc2, records2)

    def test_check_env_all_secrets_set_passes_without_leaking(self) -> None:
        proc, records = self._run(["--app", "my-gift-app", "--region", "iad", "--check-env"], include_secrets=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("All required environment secrets are SET", proc.stdout)
        self.assertNotIn("MISSING", proc.stdout)
        self.assertEqual(records, [])
        self._assert_no_secrets_leaked(proc, records)

    def test_dry_run_prints_plan_without_invoking_flyctl_or_leaking_secrets(self) -> None:
        proc, records = self._run(
            [
                "--app",
                "family-gifts-2026",
                "--region",
                "fra",
                "--org",
                "personal",
                "--volume-size",
                "3",
                "--dry-run",
            ],
            include_secrets=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(records, [], "--dry-run must NEVER invoke flyctl")
        self.assertIn("apps create family-gifts-2026 --org personal", proc.stdout)
        self.assertIn("volumes create apfa_data --app family-gifts-2026 --region fra --size 3 --yes", proc.stdout)
        self.assertIn("secrets import --app family-gifts-2026 --stage", proc.stdout)
        self.assertIn("GOOGLE_CLIENT_ID=<REDACTED>", proc.stdout)
        self.assertIn("GOOGLE_CLIENT_SECRET=<REDACTED>", proc.stdout)
        self.assertIn('primary_region="fra"', proc.stdout)
        self.assertIn('initial_size="3gb"', proc.stdout)
        self.assertIn('auto_extend_size_limit="4gb"', proc.stdout)
        self.assertIn("--remote-only --ha=false --yes", proc.stdout)
        self.assertNotIn("--primary-region", proc.stdout)
        self._assert_no_secrets_leaked(proc, records)

    def test_first_time_deploy_provisions_everything_and_verifies_live_health(self) -> None:
        with FlakyHealthServer(fail_first_n=1) as health:
            proc, records = self._run(
                [
                    "--app",
                    "circle-presents",
                    "--region",
                    "mad",
                    "--org",
                    "my-org",
                    "--volume-size",
                    "3",
                ],
                include_secrets=True,
                extra_env={
                    "MOCK_APP_EXISTS": "false",
                    "MOCK_VOLUMES_JSON": "[]",
                    "HEALTH_CHECK_URL": health.url,
                },
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self._assert_no_secrets_leaked(proc, records)
            self.assertEqual(health.requests_received, 2)

        calls = [r["argv"] for r in records]
        self.assertEqual(len(calls), 6)
        self.assertEqual(calls[0], ["status", "--app", "circle-presents", "--json"])
        self.assertEqual(calls[1], ["apps", "create", "circle-presents", "--org", "my-org"])
        self.assertEqual(calls[2], ["volumes", "list", "--app", "circle-presents", "--json"])
        self.assertEqual(
            calls[3],
            ["volumes", "create", "apfa_data", "--app", "circle-presents", "--region", "mad", "--size", "3", "--yes"],
        )

        # Verify secrets staged via `secrets import --stage` over stdin (NEVER argv!)
        self.assertEqual(calls[4], ["secrets", "import", "--app", "circle-presents", "--stage"])
        expected_stdin = (
            f"GOOGLE_CLIENT_ID={TEST_GOOGLE_CLIENT_ID}\n"
            f"GOOGLE_CLIENT_SECRET={TEST_GOOGLE_CLIENT_SECRET}\n"
            "GOOGLE_REDIRECT_URI=https://circle-presents.fly.dev/auth/google/callback\n"
        )
        self.assertEqual(records[4]["stdin"], expected_stdin)

        # Verify deploy uses generated temporary fly.toml in REPO_ROOT alongside Dockerfile without invalid --primary-region flag
        deploy_argv = calls[5]
        self.assertEqual(deploy_argv[0], "deploy")
        self.assertEqual(deploy_argv[1], "--config")
        tmp_cfg_path = Path(deploy_argv[2])
        self.assertEqual(
            tmp_cfg_path.parent.resolve(),
            REPO_ROOT.resolve(),
            "Temporary fly.toml must be created in REPO_ROOT so flyctl resolves relative Dockerfile path cleanly!",
        )
        self.assertTrue((tmp_cfg_path.parent / "Dockerfile").is_file())
        self.assertEqual(
            deploy_argv[3:],
            [
                "--dockerfile",
                str(REPO_ROOT / "Dockerfile"),
                "--app",
                "circle-presents",
                "--remote-only",
                "--ha=false",
                "--yes",
            ],
        )
        self.assertNotIn("--primary-region", deploy_argv)
        # Verify temp file was cleaned up via trap EXIT
        self.assertFalse(tmp_cfg_path.exists(), f"Temporary fly.toml {tmp_cfg_path} was not cleaned up!")

        # Verify rendered temporary fly.toml substituted app, primary_region, initial_size, and tight auto_extend_size_limit
        cfg_text = records[5]["config_contents"]
        self.assertIsNotNone(cfg_text)
        self.assertIn('app = "circle-presents"', cfg_text)
        self.assertIn('primary_region = "mad"', cfg_text)
        self.assertIn('initial_size = "3gb"', cfg_text)
        self.assertIn('auto_extend_size_limit = "4gb"', cfg_text)
        self.assertIn('auto_extend_size_threshold = 90', cfg_text)
        self.assertIn('memory = "256mb"', cfg_text)

        self.assertIn("https://circle-presents.fly.dev", proc.stdout)
        self.assertIn("https://circle-presents.fly.dev/auth/google/callback", proc.stdout)

    def test_first_time_deploy_skip_health_check_and_custom_redirect_uri(self) -> None:
        with FlakyHealthServer(fail_first_n=99) as health:
            proc, records = self._run(
                [
                    "--app",
                    "gifts-custom",
                    "--region",
                    "iad",
                    "--redirect-uri",
                    "https://gifts.example.com/auth/google/callback",
                    "--skip-health-check",
                ],
                include_secrets=True,
                extra_env={
                    "MOCK_APP_EXISTS": "false",
                    "MOCK_VOLUMES_JSON": "[]",
                    "HEALTH_CHECK_URL": health.url,
                },
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(health.requests_received, 0)
            self._assert_no_secrets_leaked(proc, records)

        secrets_rec = [r for r in records if r["argv"][:2] == ["secrets", "import"]][0]
        self.assertIn("GOOGLE_REDIRECT_URI=https://gifts.example.com/auth/google/callback\n", secrets_rec["stdin"])

    def test_idempotent_redeploy_skips_app_and_volume_creation(self) -> None:
        existing_volumes = json.dumps(
            [{"id": "vol_abc", "name": "apfa_data", "region": "iad", "state": "created", "size_gb": 1}]
        )
        proc, records = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "true",
                "MOCK_VOLUMES_JSON": existing_volumes,
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self._assert_no_secrets_leaked(proc, records)

        invoked_pairs = [(r["argv"][0], r["argv"][1] if len(r["argv"]) > 1 else "") for r in records]
        self.assertNotIn(("apps", "create"), invoked_pairs)
        self.assertNotIn(("volumes", "create"), invoked_pairs)
        self.assertIn(("secrets", "import"), invoked_pairs)
        self.assertIn(("deploy", "--config"), invoked_pairs)

    def test_active_volume_in_different_region_aborts_to_prevent_split_brain(self) -> None:
        other_region_volumes = json.dumps(
            [{"id": "vol_fra", "name": "apfa_data", "region": "fra", "state": "created"}]
        )
        proc, records = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "true",
                "MOCK_VOLUMES_JSON": other_region_volumes,
            },
        )
        self.assertNotEqual(proc.returncode, 0, "Deploying to a different region than existing active volume must abort!")
        self.assertIn("fra", proc.stderr)
        self.assertIn("split-brain", proc.stderr)
        invoked_pairs = [(r["argv"][0], r["argv"][1] if len(r["argv"]) > 1 else "") for r in records]
        self.assertNotIn(("volumes", "create"), invoked_pairs)
        self.assertNotIn(("deploy", "--config"), invoked_pairs)
        self._assert_no_secrets_leaked(proc, records)

    def test_destroyed_volumes_still_allow_fresh_volume_creation(self) -> None:
        destroyed_volumes = json.dumps(
            [
                {"id": "vol_old_fra", "name": "apfa_data", "region": "fra", "state": "destroyed"},
                {"id": "vol_old_iad", "name": "apfa_data", "region": "iad", "state": "destroyed"},
            ]
        )
        proc, records = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "true",
                "MOCK_VOLUMES_JSON": destroyed_volumes,
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self._assert_no_secrets_leaked(proc, records)
        calls = [r["argv"] for r in records]
        self.assertIn(
            ["volumes", "create", "apfa_data", "--app", "apresentforall", "--region", "iad", "--size", "1", "--yes"],
            calls,
        )

    def test_volumes_list_failure_aborts_immediately_without_creating_duplicate_volume(self) -> None:
        proc, records = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "true",
                "MOCK_VOLUMES_FAIL": "true",
            },
        )
        self.assertNotEqual(proc.returncode, 0, "volumes list failure must abort!")
        self.assertIn("unauthorized API request", proc.stderr)
        invoked_pairs = [(r["argv"][0], r["argv"][1] if len(r["argv"]) > 1 else "") for r in records]
        self.assertNotIn(("volumes", "create"), invoked_pairs)
        self.assertNotIn(("deploy", "--config"), invoked_pairs)
        self._assert_no_secrets_leaked(proc, records)

    def test_secrets_with_embedded_newlines_rejected_cleanly(self) -> None:
        for secret_var in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "FLY_API_TOKEN"):
            for bad_val in ("abc\nINJECTED=1", "abc\rINJECTED=1"):
                with self.subTest(var=secret_var, bad_val=repr(bad_val)):
                    if self.log_file.exists():
                        self.log_file.unlink()
                    proc, records = self._run(
                        ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
                        include_secrets=True,
                        extra_env={secret_var: bad_val},
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(records, [], "flyctl must not be called when secret has embedded newline")
                    self.assertNotIn("INJECTED", proc.stdout + proc.stderr)
                    self._assert_no_secrets_leaked(proc, records)

    def test_missing_secrets_rejected_before_flyctl(self) -> None:
        proc, records = self._run(["--app", "apresentforall", "--skip-health-check"], include_secrets=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(records, [])
        self._assert_no_secrets_leaked(proc, records)

    def test_input_validation_rejects_invalid_and_malicious_inputs(self) -> None:
        bad_invocations = [
            # Invalid app names
            ["--app", "MyUpperCaseApp", "--dry-run"],
            ["--app", "ab", "--dry-run"],
            ["--app", "-leading-dash", "--dry-run"],
            ["--app", "trailing-dash-", "--dry-run"],
            ["--app", "bad_underscore", "--dry-run"],
            ["--app", "app;rm -rf /", "--dry-run"],
            ["--app", "app$(whoami)", "--dry-run"],
            # Invalid regions
            ["--region", "us-east-1", "--dry-run"],
            ["--region", "IAD", "--dry-run"],
            ["--region", "ia", "--dry-run"],
            ["--region", "iad;id", "--dry-run"],
            # Invalid orgs (including trailing hyphen)
            ["--org", "BadOrg", "--dry-run"],
            ["--org", "-bad", "--dry-run"],
            ["--org", "trailing-hyphen-", "--dry-run"],
            ["--org", "personal;id", "--dry-run"],
            # Invalid volume sizes
            ["--volume-size", "0", "--dry-run"],
            ["--volume-size", "-1", "--dry-run"],
            ["--volume-size", "501", "--dry-run"],
            ["--volume-size", "1gb", "--dry-run"],
            ["--volume-size", "1;id", "--dry-run"],
            # Invalid redirect URIs
            ["--redirect-uri", "http://apresentforall.fly.dev/auth/google/callback", "--dry-run"],
            ["--redirect-uri", "javascript:alert(1)", "--dry-run"],
            ["--redirect-uri", "https://apresentforall.fly.dev/cb;id", "--dry-run"],
            ["--redirect-uri", "https://apresentforall.fly.dev/cb $(id)", "--dry-run"],
            ["--redirect-uri", "https://apresentforall.fly.dev/cb\nEXTRA=1", "--dry-run"],
            # Unknown / incomplete flags
            ["--unknown-flag"],
            ["--app"],
            ["--region"],
        ]

        for args in bad_invocations:
            with self.subTest(args=args):
                if self.log_file.exists():
                    self.log_file.unlink()
                proc, records = self._run(args, include_secrets=True)
                self.assertNotEqual(proc.returncode, 0, f"Expected failure for {args}, got exit 0")
                self.assertEqual(records, [], f"flyctl must not be called on invalid input {args}")
                self._assert_no_secrets_leaked(proc, records)

        # Invalid health-check retry env vars
        for env_key, env_val in (
            ("HEALTH_CHECK_MAX_ATTEMPTS", "0"),
            ("HEALTH_CHECK_MAX_ATTEMPTS", "abc"),
            ("HEALTH_CHECK_INTERVAL_SECS", "0"),
            ("HEALTH_CHECK_INTERVAL_SECS", "1;id"),
        ):
            with self.subTest(env_key=env_key, env_val=env_val):
                proc, records = self._run(["--dry-run"], include_secrets=True, extra_env={env_key: env_val})
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(records, [])

    def test_static_config_and_workflow_security_invariants(self) -> None:
        for path in (DEPLOY_SCRIPT, WORKFLOW_FILE, FLY_TOML, DOCKERFILE, ENTRYPOINT, DOCKERIGNORE, SVG_BADGE):
            self.assertTrue(path.is_file(), f"Missing expected deployment file: {path}")
        self.assertTrue(os.access(DEPLOY_SCRIPT, os.X_OK), "scripts/deploy_fly.sh must be executable")
        self.assertTrue(os.access(ENTRYPOINT, os.X_OK), "docker-entrypoint.sh must be executable")

        # Verify GitHub Actions workflow security invariants + immutable SHA pinning
        workflow = WORKFLOW_FILE.read_text(encoding="utf-8")
        self.assertIn("contents: read", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("timeout-minutes: 30", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("GITHUB_STEP_SUMMARY", workflow)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", workflow)
        self.assertIn("superfly/flyctl-actions/setup-flyctl@bbcd1a56a152a17ba6a0f72011ea586b7364cbaa", workflow)
        self.assertIn('if [[ "$APP_NAME" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ ]]; then', workflow)

        # Ensure zero direct ${{ ... }} interpolation inside any run: (single-line or block)
        self._assert_zero_run_interpolation(workflow)

        # Verify fly.toml stateful single-machine invariants + auto_extend_size_limit
        fly_cfg = FLY_TOML.read_text(encoding="utf-8")
        for expected in (
            'primary_region = "iad"',
            'kill_signal = "SIGTERM"',
            'kill_timeout = 10',
            'HOST = "0.0.0.0"',
            'PORT = "8080"',
            'DATA_DIR = "/data"',
            'COOKIE_SECURE = "true"',
            'ALLOW_PRIVATE_SCRAPE_URLS = "false"',
            'source = "apfa_data"',
            'destination = "/data"',
            'initial_size = "1gb"',
            'auto_extend_size_threshold = 90',
            'auto_extend_size_increment = "1gb"',
            'auto_extend_size_limit = "2gb"',
            'internal_port = 8080',
            'force_https = true',
            'auto_stop_machines = "stop"',
            'auto_start_machines = true',
            'min_machines_running = 0',
            'path = "/api/health"',
            'memory = "256mb"',
        ):
            self.assertIn(expected, fly_cfg)

        # Verify Dockerfile hardening invariants (root:root /app, appuser /data)
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("debian:bookworm-slim", dockerfile)
        self.assertIn("gosu", dockerfile)
        self.assertIn("appuser", dockerfile)
        self.assertIn("COPY --from=builder --chown=root:root", dockerfile)
        self.assertIn("COPY --chown=root:root static /app/static", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)
        self.assertIn("/api/health", dockerfile)
        self.assertIn('ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]', dockerfile)

        # Verify docker-entrypoint.sh uses chown -RP (no symlink dereference)
        entrypoint_src = ENTRYPOINT.read_text(encoding="utf-8")
        self.assertIn("chown -RP appuser:appuser", entrypoint_src)
        self.assertIn("stat -c '%u:%g'", entrypoint_src)

    def test_check_env_optional_resend_vars_unset_and_set_without_leaking(self) -> None:
        # 1. Omitted Resend vars: passes with NOT SET (optional)
        proc_unset, records_unset = self._run(
            ["--app", "my-gift-app", "--region", "iad", "--check-env"],
            include_secrets=True,
        )
        self.assertEqual(proc_unset.returncode, 0, proc_unset.stderr)
        self.assertEqual(records_unset, [])
        self.assertIn("Optional email (Resend) secrets:", proc_unset.stdout)
        for var_name in ("RESEND_API_KEY", "MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
            self.assertRegex(
                proc_unset.stdout,
                rf"{var_name}:\s+NOT SET \(optional\)",
                f"Expected {var_name} to report NOT SET (optional)",
            )
        self.assertNotIn("MISSING", proc_unset.stdout)
        self._assert_no_secrets_leaked(proc_unset, records_unset)

        # 2. Provided Resend vars: passes with SET and NEVER leaks any value
        proc_set, records_set = self._run(
            ["--app", "my-gift-app", "--region", "iad", "--check-env"],
            include_secrets=True,
            extra_env={
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
                "MAIL_FROM": TEST_MAIL_FROM,
                "MAIL_REPLY_TO": TEST_MAIL_REPLY_TO,
                "APP_PUBLIC_URL": TEST_APP_PUBLIC_URL,
            },
        )
        self.assertEqual(proc_set.returncode, 0, proc_set.stderr)
        self.assertEqual(records_set, [])
        for var_name in ("RESEND_API_KEY", "MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
            self.assertRegex(
                proc_set.stdout,
                rf"{var_name}:\s+SET\b",
                f"Expected {var_name} to report SET",
            )
        combined = proc_set.stdout + "\n" + proc_set.stderr
        for sensitive in (TEST_RESEND_API_KEY, TEST_MAIL_FROM, TEST_MAIL_REPLY_TO, TEST_APP_PUBLIC_URL):
            self.assertNotIn(sensitive, combined)
        self._assert_no_secrets_leaked(proc_set, records_set)

    def test_dry_run_reports_optional_resend_staging_without_leaking(self) -> None:
        # Without Resend vars
        proc_off, records_off = self._run(
            ["--app", "family-gifts-2026", "--region", "fra", "--dry-run"],
            include_secrets=True,
        )
        self.assertEqual(proc_off.returncode, 0, proc_off.stderr)
        self.assertEqual(records_off, [])
        self.assertIn("Optional Resend email secrets not configured", proc_off.stdout)
        self.assertNotIn("RESEND_API_KEY=<REDACTED>", proc_off.stdout)

        # With RESEND_API_KEY only (no APP_PUBLIC_URL): APP_PUBLIC_URL must NOT be auto-staged
        proc_key_only, records_key_only = self._run(
            [
                "--app",
                "family-gifts-2026",
                "--region",
                "fra",
                "--redirect-uri",
                "https://gifts.example.com/auth/google/callback",
                "--dry-run",
            ],
            include_secrets=True,
            extra_env={"RESEND_API_KEY": TEST_RESEND_API_KEY},
        )
        self.assertEqual(proc_key_only.returncode, 0, proc_key_only.stderr)
        self.assertEqual(records_key_only, [])
        self.assertIn("Optional Resend email secrets will be staged via stdin", proc_key_only.stdout)
        self.assertIn("RESEND_API_KEY=<REDACTED>", proc_key_only.stdout)
        self.assertNotIn("APP_PUBLIC_URL=", proc_key_only.stdout)
        self._assert_no_secrets_leaked(proc_key_only, records_key_only)

        # With all 4 Resend vars explicitly set
        proc_on, records_on = self._run(
            ["--app", "family-gifts-2026", "--region", "fra", "--dry-run"],
            include_secrets=True,
            extra_env={
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
                "MAIL_FROM": TEST_MAIL_FROM,
                "MAIL_REPLY_TO": TEST_MAIL_REPLY_TO,
                "APP_PUBLIC_URL": TEST_APP_PUBLIC_URL,
            },
        )
        self.assertEqual(proc_on.returncode, 0, proc_on.stderr)
        self.assertEqual(records_on, [])
        self.assertIn("Optional Resend email secrets will be staged via stdin", proc_on.stdout)
        self.assertIn("RESEND_API_KEY=<REDACTED>", proc_on.stdout)
        self.assertIn("MAIL_FROM=<REDACTED>", proc_on.stdout)
        self.assertIn("MAIL_REPLY_TO=<REDACTED>", proc_on.stdout)
        self.assertIn("APP_PUBLIC_URL=<REDACTED>", proc_on.stdout)
        combined = proc_on.stdout + "\n" + proc_on.stderr
        for sensitive in (TEST_RESEND_API_KEY, TEST_MAIL_FROM, TEST_MAIL_REPLY_TO, TEST_APP_PUBLIC_URL):
            self.assertNotIn(sensitive, combined)
        self._assert_no_secrets_leaked(proc_on, records_on)

    def test_deploy_stages_optional_resend_secrets_via_stdin_and_omits_unset_public_url(self) -> None:
        # Case A: All 4 Resend env vars explicitly provided
        proc_full, records_full = self._run(
            ["--app", "circle-mail-full", "--region", "mad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "false",
                "MOCK_VOLUMES_JSON": "[]",
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
                "MAIL_FROM": TEST_MAIL_FROM,
                "MAIL_REPLY_TO": TEST_MAIL_REPLY_TO,
                "APP_PUBLIC_URL": TEST_APP_PUBLIC_URL,
            },
        )
        self.assertEqual(proc_full.returncode, 0, f"stdout:\n{proc_full.stdout}\nstderr:\n{proc_full.stderr}")
        self._assert_no_secrets_leaked(proc_full, records_full)
        combined_full = proc_full.stdout + "\n" + proc_full.stderr
        for sensitive in (TEST_RESEND_API_KEY, TEST_MAIL_FROM, TEST_MAIL_REPLY_TO):
            self.assertNotIn(sensitive, combined_full)
        self.assertIn("Email Notifications (Resend):       ENABLED", proc_full.stdout)

        secrets_rec = [r for r in records_full if r["argv"][:2] == ["secrets", "import"]][0]
        expected_stdin_full = (
            f"GOOGLE_CLIENT_ID={TEST_GOOGLE_CLIENT_ID}\n"
            f"GOOGLE_CLIENT_SECRET={TEST_GOOGLE_CLIENT_SECRET}\n"
            "GOOGLE_REDIRECT_URI=https://circle-mail-full.fly.dev/auth/google/callback\n"
            f"RESEND_API_KEY={TEST_RESEND_API_KEY}\n"
            f"MAIL_FROM={TEST_MAIL_FROM}\n"
            f"MAIL_REPLY_TO={TEST_MAIL_REPLY_TO}\n"
            f"APP_PUBLIC_URL={TEST_APP_PUBLIC_URL}\n"
        )
        self.assertEqual(secrets_rec["stdin"], expected_stdin_full)

        # Case B: RESEND_API_KEY set without APP_PUBLIC_URL (with custom --redirect-uri) ->
        # omits APP_PUBLIC_URL so src/config.rs derives it from GOOGLE_REDIRECT_URI -> FLY_APP_NAME fallback
        if self.log_file.exists():
            self.log_file.unlink()
        proc_omitted, records_omitted = self._run(
            [
                "--app",
                "circle-mail-def",
                "--region",
                "iad",
                "--redirect-uri",
                "https://gifts.example.com/auth/google/callback",
                "--skip-health-check",
            ],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "false",
                "MOCK_VOLUMES_JSON": "[]",
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
            },
        )
        self.assertEqual(proc_omitted.returncode, 0, proc_omitted.stderr)
        self._assert_no_secrets_leaked(proc_omitted, records_omitted)
        secrets_rec_omitted = [r for r in records_omitted if r["argv"][:2] == ["secrets", "import"]][0]
        expected_stdin_omitted = (
            f"GOOGLE_CLIENT_ID={TEST_GOOGLE_CLIENT_ID}\n"
            f"GOOGLE_CLIENT_SECRET={TEST_GOOGLE_CLIENT_SECRET}\n"
            "GOOGLE_REDIRECT_URI=https://gifts.example.com/auth/google/callback\n"
            f"RESEND_API_KEY={TEST_RESEND_API_KEY}\n"
        )
        self.assertEqual(secrets_rec_omitted["stdin"], expected_stdin_omitted)
        self.assertNotIn("APP_PUBLIC_URL=", secrets_rec_omitted["stdin"])

    def test_optional_mail_vars_with_embedded_newlines_rejected_cleanly(self) -> None:
        for mail_var in ("RESEND_API_KEY", "MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
            for bad_val in ("fake-val\nINJECTED=1", "fake-val\rINJECTED=1"):
                with self.subTest(var=mail_var, bad_val=repr(bad_val)):
                    if self.log_file.exists():
                        self.log_file.unlink()
                    proc, records = self._run(
                        ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
                        include_secrets=True,
                        extra_env={mail_var: bad_val},
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(records, [], f"flyctl must not be called when {mail_var} has embedded CR/LF")
                    self.assertNotIn("INJECTED", proc.stdout + proc.stderr)
                    self._assert_no_secrets_leaked(proc, records)

    def test_workflow_passes_optional_resend_secrets_without_echoing(self) -> None:
        workflow = WORKFLOW_FILE.read_text(encoding="utf-8")
        deploy_marker = "      - name: Deploy stateful app to Fly.io"
        summary_marker = "      - name: Write deployment summary"
        deploy_idx = workflow.index(deploy_marker)
        summary_idx = workflow.index(summary_marker)
        deploy_step = workflow[deploy_idx:summary_idx]
        deploy_env = deploy_step[: deploy_step.index("        run:")]
        summary_step = workflow[summary_idx:]

        strict_secrets = (
            "FLY_API_TOKEN",
            "GOOGLE_CLIENT_ID",
            "GOOGLE_CLIENT_SECRET",
            "RESEND_API_KEY",
        )
        repo_var_or_secret_configs = (
            "MAIL_FROM",
            "MAIL_REPLY_TO",
            "APP_PUBLIC_URL",
            "LEGAL_OPERATOR_NAME",
            "LEGAL_OPERATOR_ADDRESS",
            "LEGAL_CONTACT_EMAIL",
            "LEGAL_DPO_EMAIL",
            "LEGAL_REGISTER_INFO",
            "LEGAL_VAT_ID",
            "LEGAL_JURISDICTION",
            "LEGAL_PRIVACY_POLICY_VERSION",
        )

        # Sensitive credentials MUST come strictly from secrets.* (never vars.* or inputs.*)
        for secret_var in strict_secrets:
            self.assertIn(
                f"{secret_var}: ${{{{ secrets.{secret_var} }}}}",
                deploy_env,
                f"Expected Deploy step env to pass credential {secret_var} strictly via secrets.*",
            )
            self.assertNotIn(f"vars.{secret_var}", workflow)
            self.assertNotIn(f"inputs.{secret_var}", workflow)
            self.assertNotIn(secret_var, summary_step)
            self.assertNotIn(f"${secret_var}", workflow)
            self.assertNotIn(f"${{{secret_var}}}", workflow)

        # All 11 non-secret mail/public-URL/legal config vars support vars.* || secrets.*
        for cfg_var in repo_var_or_secret_configs:
            self.assertIn(
                f"{cfg_var}: ${{{{ vars.{cfg_var} || secrets.{cfg_var} }}}}",
                deploy_env,
                f"Expected Deploy step env to support vars.{cfg_var} || secrets.{cfg_var}",
            )
            self.assertNotIn(cfg_var, summary_step, f"{cfg_var} must not be passed to summary step")
            self.assertNotIn(f"${cfg_var}", workflow)
            self.assertNotIn(f"${{{cfg_var}}}", workflow)

    def _assert_zero_run_interpolation(self, workflow: str) -> None:
        import re

        lines = workflow.splitlines()
        in_run_block = False
        run_indent = 0
        for idx, line in enumerate(lines, start=1):
            if in_run_block:
                if line.strip() and (len(line) - len(line.lstrip())) <= run_indent:
                    in_run_block = False
                else:
                    self.assertNotIn(
                        "${{",
                        line,
                        f"Shell injection risk: found ${{{{ expression inside run: block on line {idx}: {line}",
                    )
                    continue
            m_run = re.match(r"^(\s*(?:-\s+)?)run:\s*(.*)$", line)
            if m_run:
                rest = m_run.group(2).strip()
                if rest.startswith("|") or rest.startswith(">"):
                    in_run_block = True
                    run_indent = len(line) - len(line.lstrip())
                    continue
                self.assertNotIn(
                    "${{",
                    rest,
                    f"Shell injection risk: found ${{{{ expression inside single-line run: on line {idx}: {line}",
                )

    def test_workflow_dispatch_inputs_budget_and_zero_run_interpolation(self) -> None:
        import re

        workflow = WORKFLOW_FILE.read_text(encoding="utf-8")
        lines = workflow.splitlines()

        # Verify expected workflow_dispatch inputs (clean 5-input form preserved)
        in_inputs = False
        input_names = []
        for line in lines:
            if re.match(r"^    inputs:\s*$", line):
                in_inputs = True
                continue
            if in_inputs:
                if line and not line.startswith("      "):
                    break
                m = re.match(r"^      ([a-z0-9_]+):\s*$", line)
                if m:
                    input_names.append(m.group(1))
        self.assertEqual(
            input_names,
            ["app_name", "region", "volume_size_gb", "fly_org", "dry_run"],
            f"Unexpected workflow_dispatch inputs: {input_names}",
        )

        # Verify dangerous / container-invariant vars are NEVER exposed in fly-deploy.yml
        for forbidden in (
            "ALLOW_PRIVATE_SCRAPE_URLS",
            "MAIL_ALLOW_LOCAL_ENDPOINT",
            "COOKIE_SECURE",
            "GOOGLE_AUTH_URL",
            "GOOGLE_TOKEN_URL",
            "GOOGLE_USERINFO_URL",
            "vars.DATA_DIR",
            "vars.STATIC_DIR",
            "vars.HOST",
            "vars.PORT",
            "secrets.DATA_DIR",
            "secrets.STATIC_DIR",
            "secrets.HOST",
            "secrets.PORT",
        ):
            self.assertNotIn(forbidden, workflow, f"Dangerous/locked variable {forbidden} must NOT be in fly-deploy.yml")

        self._assert_zero_run_interpolation(workflow)

    def test_new_infra_legal_mail_flags_and_tomllib_escaping(self) -> None:
        import tomllib

        special_operator = 'Rivera & Sons | "Gifting" \\ Co. — España'
        special_address = 'Calle Mayor 12, 2º "B" & Anexo, 28013 Madrid'
        special_jurisdiction = "EU/EEA (GDPR) & Spain (LSSI-CE)"

        proc, records = self._run(
            [
                "--app",
                "custom-gifts",
                "--region",
                "mad",
                "--org",
                "acme-org",
                "--volume-name",
                "custom_vol_1",
                "--volume-size",
                "4",
                "--volume-auto-extend-threshold",
                "85",
                "--volume-auto-extend-increment",
                "2",
                "--volume-auto-extend-limit",
                "10",
                "--vm-memory",
                "512mb",
                "--vm-cpu-kind",
                "shared",
                "--vm-cpus",
                "2",
                "--auto-stop-machines",
                "suspend",
                "--auto-start-machines",
                "true",
                "--min-machines-running",
                "1",
                "--concurrency-soft-limit",
                "40",
                "--concurrency-hard-limit",
                "80",
                "--rust-log",
                "apresentforall=debug,tower_http=warn",
                "--deploy-repo-url",
                "https://github.com/acme/custom-gifts",
                "--mail-provider",
                "resend",
                "--resend-api-base-url",
                "https://api.eu.resend.com",
                "--skip-health-check",
            ],
            include_secrets=True,
            extra_env={
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
                "LEGAL_OPERATOR_NAME": special_operator,
                "LEGAL_OPERATOR_ADDRESS": special_address,
                "LEGAL_CONTACT_EMAIL": "legal@acme.example",
                "LEGAL_DPO_EMAIL": "dpo@acme.example",
                "LEGAL_REGISTER_INFO": "HRB 12345 B (Amtsgericht Berlin)",
                "LEGAL_VAT_ID": "DE123456789",
                "LEGAL_JURISDICTION": special_jurisdiction,
                "LEGAL_PRIVACY_POLICY_VERSION": "2026-12-11",
            },
        )
        self.assertEqual(proc.returncode, 0, f"Deploy failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        self._assert_no_secrets_leaked(proc, records)

        deploy_recs = [r for r in records if r["argv"] and r["argv"][0] == "deploy"]
        self.assertEqual(len(deploy_recs), 1)
        toml_text = deploy_recs[0].get("config_contents", "")
        self.assertTrue(toml_text, "Expected rendered fly.toml content")

        parsed = tomllib.loads(toml_text)
        self.assertEqual(parsed["app"], "custom-gifts")
        self.assertEqual(parsed["primary_region"], "mad")
        self.assertEqual(parsed["mounts"]["source"], "custom_vol_1")
        self.assertEqual(parsed["mounts"]["destination"], "/data")
        self.assertEqual(parsed["mounts"]["initial_size"], "4gb")
        self.assertEqual(parsed["mounts"]["auto_extend_size_threshold"], 85)
        self.assertEqual(parsed["mounts"]["auto_extend_size_increment"], "2gb")
        self.assertEqual(parsed["mounts"]["auto_extend_size_limit"], "10gb")
        self.assertEqual(parsed["vm"][0]["memory"], "512mb")
        self.assertEqual(parsed["vm"][0]["cpu_kind"], "shared")
        self.assertEqual(parsed["vm"][0]["cpus"], 2)
        self.assertEqual(parsed["http_service"]["auto_stop_machines"], "suspend")
        self.assertEqual(parsed["http_service"]["auto_start_machines"], True)
        self.assertEqual(parsed["http_service"]["min_machines_running"], 1)
        self.assertEqual(parsed["http_service"]["concurrency"]["soft_limit"], 40)
        self.assertEqual(parsed["http_service"]["concurrency"]["hard_limit"], 80)

        env_tbl = parsed["env"]
        self.assertEqual(env_tbl["RUST_LOG"], "apresentforall=debug,tower_http=warn")
        self.assertEqual(env_tbl["DEPLOY_REPO_URL"], "https://github.com/acme/custom-gifts")
        self.assertEqual(env_tbl["MAIL_PROVIDER"], "resend")
        self.assertEqual(env_tbl["RESEND_API_BASE_URL"], "https://api.eu.resend.com")
        self.assertEqual(env_tbl["LEGAL_OPERATOR_NAME"], special_operator)
        self.assertEqual(env_tbl["LEGAL_OPERATOR_ADDRESS"], special_address)
        self.assertEqual(env_tbl["LEGAL_CONTACT_EMAIL"], "legal@acme.example")
        self.assertEqual(env_tbl["LEGAL_DPO_EMAIL"], "dpo@acme.example")
        self.assertEqual(env_tbl["LEGAL_REGISTER_INFO"], "HRB 12345 B (Amtsgericht Berlin)")
        self.assertEqual(env_tbl["LEGAL_VAT_ID"], "DE123456789")
        self.assertEqual(env_tbl["LEGAL_JURISDICTION"], special_jurisdiction)
        self.assertEqual(env_tbl["LEGAL_PRIVACY_POLICY_VERSION"], "2026-12-11")
        # Container invariants MUST remain locked
        self.assertEqual(env_tbl["HOST"], "0.0.0.0")
        self.assertEqual(env_tbl["PORT"], "8080")
        self.assertEqual(env_tbl["DATA_DIR"], "/data")
        self.assertEqual(env_tbl["STATIC_DIR"], "/app/static")
        self.assertEqual(env_tbl["COOKIE_SECURE"], "true")

    def test_validation_guards_reject_unsafe_or_invalid_combinations(self) -> None:
        invalid_cases = [
            # Single-machine stateful cap
            ("min_machines_gt_1", ["--min-machines-running", "2"], {}),
            # Auto-stop with auto-start disabled locks out idle app
            ("auto_stop_lockout", ["--auto-stop-machines", "stop", "--auto-start-machines", "false"], {}),
            # Volume extend limit < initial size
            ("vol_limit_lt_size", ["--volume-size", "5", "--volume-auto-extend-limit", "3"], {}),
            # Concurrency hard < soft
            ("concurrency_hard_lt_soft", ["--concurrency-soft-limit", "80", "--concurrency-hard-limit", "40"], {}),
            # Invalid Fly.io VM CPU/RAM combinations
            ("perf_256mb", ["--vm-cpu-kind", "performance", "--vm-cpus", "1", "--vm-memory", "256mb"], {}),
            ("shared_1cpu_4gb", ["--vm-cpu-kind", "shared", "--vm-cpus", "1", "--vm-memory", "4gb"], {}),
            # Invalid mail provider / private Resend endpoint
            ("bad_mail_provider", ["--mail-provider", "smtp"], {}),
            ("http_resend_url", ["--resend-api-base-url", "http://api.resend.com"], {}),
            ("private_resend_url", ["--resend-api-base-url", "https://127.0.0.1:8443"], {}),
            ("metadata_resend_url", ["--resend-api-base-url", "https://169.254.169.254/latest"], {}),
            # Hard-blocked dangerous debug-only env vars
            ("block_ssrf_bypass", [], {"ALLOW_PRIVATE_SCRAPE_URLS": "true"}),
            ("block_local_mail_bypass", [], {"MAIL_ALLOW_LOCAL_ENDPOINT": "true"}),
            ("block_insecure_cookie", [], {"COOKIE_SECURE": "false"}),
            ("block_google_auth_override", [], {"GOOGLE_AUTH_URL": "https://evil.example/auth"}),
            ("block_google_token_override", [], {"GOOGLE_TOKEN_URL": "https://evil.example/token"}),
            ("block_google_userinfo_override", [], {"GOOGLE_USERINFO_URL": "https://evil.example/userinfo"}),
            # Control chars in LEGAL_* vars
            ("legal_newline_injection", [], {"LEGAL_OPERATOR_NAME": "Evil\n[env]\nCOOKIE_SECURE = 'false'"}),
        ]
        for label, extra_args, extra_env in invalid_cases:
            with self.subTest(case=label):
                if self.log_file.exists():
                    self.log_file.unlink()
                proc, records = self._run(
                    ["--app", "apresentforall", "--region", "iad", "--skip-health-check", *extra_args],
                    include_secrets=True,
                    extra_env=extra_env,
                )
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Expected non-zero exit for invalid case {label}, stdout={proc.stdout}, stderr={proc.stderr}",
                )
                self.assertEqual(records, [], f"flyctl must not be called for invalid case {label}")
                self._assert_no_secrets_leaked(proc, records)

    def test_google_redirect_uri_from_env_and_mail_provider_disabled(self) -> None:
        import tomllib

        proc, records = self._run(
            ["--app", "family-app", "--region", "fra", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "GOOGLE_REDIRECT_URI": "https://gifts.family.example/auth/google/callback",
                "RESEND_API_KEY": TEST_RESEND_API_KEY,
                "MAIL_PROVIDER": "disabled",
            },
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
        secrets_rec = [r for r in records if r["argv"][:2] == ["secrets", "import"]][0]
        self.assertIn("GOOGLE_REDIRECT_URI=https://gifts.family.example/auth/google/callback\n", secrets_rec["stdin"])
        deploy_rec = [r for r in records if r["argv"] and r["argv"][0] == "deploy"][0]
        # Verify TMP_FLY_TOML was created with strict 0600 (no group/other bits)
        self.assertIsNotNone(deploy_rec.get("config_mode"))
        self.assertEqual(deploy_rec["config_mode"] & 0o077, 0, f"Expected 0600 mode, got {oct(deploy_rec['config_mode'])}")
        parsed = tomllib.loads(deploy_rec["config_contents"])
        self.assertEqual(parsed["env"]["MAIL_PROVIDER"], "disabled")
        self.assertIn("Disabled (MAIL_PROVIDER=disabled)", proc.stdout)

    def test_extended_ssrf_whitespace_invariants_and_ci_health_url_guards(self) -> None:
        invalid_cases = [
            # Whitespace-padded, uppercase, numeric, and bogus security-invariant bypass attempts
            ("cookie_false_padded", [], {"COOKIE_SECURE": " FALSE "}),
            ("cookie_zero", [], {"COOKIE_SECURE": "0"}),
            ("cookie_bogus", [], {"COOKIE_SECURE": "maybe"}),
            ("private_scrape_padded", [], {"ALLOW_PRIVATE_SCRAPE_URLS": " true "}),
            ("private_scrape_bogus", [], {"ALLOW_PRIVATE_SCRAPE_URLS": "enabled"}),
            ("local_mail_padded", [], {"MAIL_ALLOW_LOCAL_ENDPOINT": " 1 "}),
            ("local_mail_bogus", [], {"MAIL_ALLOW_LOCAL_ENDPOINT": "yes_please"}),
            # Extended RESEND_API_BASE_URL SSRF bypasses
            ("resend_127_0_0_2", ["--resend-api-base-url", "https://127.0.0.2"], {}),
            ("resend_127_1", ["--resend-api-base-url", "https://127.1"], {}),
            ("resend_0_0_0_1", ["--resend-api-base-url", "https://0.0.0.1"], {}),
            ("resend_localhost_dot", ["--resend-api-base-url", "https://localhost."], {}),
            ("resend_sub_localhost", ["--resend-api-base-url", "https://evil.localhost"], {}),
            ("resend_fly_internal", ["--resend-api-base-url", "https://app.internal"], {}),
            ("resend_flycast", ["--resend-api-base-url", "https://app.flycast"], {}),
            ("resend_mdns_local", ["--resend-api-base-url", "https://svc.local"], {}),
            ("resend_cgnat", ["--resend-api-base-url", "https://100.64.0.1"], {}),
            ("resend_decimal_ip", ["--resend-api-base-url", "https://2130706433"], {}),
            ("resend_hex_ip", ["--resend-api-base-url", "https://0x7f000001"], {}),
            ("resend_octal_ip", ["--resend-api-base-url", "https://0177.0.0.1"], {}),
            ("resend_port_zero", ["--resend-api-base-url", "https://api.resend.com:0"], {}),
            ("resend_port_overflow", ["--resend-api-base-url", "https://api.resend.com:99999"], {}),
            # RFC 6749 forbids '#' fragments in OAuth redirect URIs
            ("redirect_fragment", ["--redirect-uri", "https://app.example.com/auth/google/callback#frag"], {}),
            ("redirect_port_overflow", ["--redirect-uri", "https://app.example.com:99999/auth/google/callback"], {}),
            # Plaintext http:// health check URL forbidden when GITHUB_ACTIONS=true
            ("ci_http_health_url", [], {"GITHUB_ACTIONS": "true", "HEALTH_CHECK_URL": "http://127.0.0.1:8080/api/health"}),
        ]
        for label, extra_args, extra_env in invalid_cases:
            with self.subTest(case=label):
                if self.log_file.exists():
                    self.log_file.unlink()
                proc, records = self._run(
                    ["--app", "apresentforall", "--region", "iad", "--skip-health-check", *extra_args],
                    include_secrets=True,
                    extra_env=extra_env,
                )
                self.assertNotEqual(proc.returncode, 0, f"Expected failure for {label}; stdout={proc.stdout}")
                self.assertEqual(records, [], f"flyctl must not be called for {label}")
                self._assert_no_secrets_leaked(proc, records)

    def test_pure_bash_toml_fallback_matches_python_renderer_and_escapes_special_chars(self) -> None:
        import shutil
        import tomllib

        # Build a restricted PATH containing required POSIX tools + jq, intentionally EXCLUDING python3
        no_py_bin = self.tmp_path / "no_python_bin"
        no_py_bin.mkdir(exist_ok=True)
        for tool in ("bash", "cat", "chmod", "cp", "dirname", "env", "jq", "mktemp", "printf", "rm", "sed", "tr", "uname", "mkdir"):
            found = shutil.which(tool)
            if found:
                target = no_py_bin / tool
                if not target.exists():
                    target.symlink_to(found)
        # Note: mock flyctl uses `#!/usr/bin/env python3`, so give mock flyctl an explicit python3 shebang copy
        real_python = shutil.which("python3")
        self.assertIsNotNone(real_python)
        mock_flyctl_abs = self.tmp_path / "mock_flyctl_abs.py"
        mock_flyctl_abs.write_text(
            MOCK_FLYCTL_SCRIPT.replace("#!/usr/bin/env python3", f"#!{real_python}", 1),
            encoding="utf-8",
        )
        mock_flyctl_abs.chmod(0o755)

        special_operator = 'Rivera & Sons | "Gifting" \\ Co. — España'
        special_address = 'Calle Mayor 12, 2º "B" & Anexo, 28013 Madrid'

        env = {
            "PATH": str(no_py_bin),
            "FLYCTL_BIN": str(mock_flyctl_abs),
            "MOCK_FLYCTL_LOG": str(self.log_file),
            "FLY_API_TOKEN": TEST_FLY_TOKEN,
            "GOOGLE_CLIENT_ID": TEST_GOOGLE_CLIENT_ID,
            "GOOGLE_CLIENT_SECRET": TEST_GOOGLE_CLIENT_SECRET,
            "LEGAL_OPERATOR_NAME": special_operator,
            "LEGAL_OPERATOR_ADDRESS": special_address,
            "LEGAL_CONTACT_EMAIL": "legal@acme.example",
            "LEGAL_DPO_EMAIL": "dpo@acme.example",
            "LEGAL_REGISTER_INFO": "HRB 99999 B",
            "LEGAL_VAT_ID": "DE999999999",
            "LEGAL_JURISDICTION": "EU/EEA & Spain",
            "LEGAL_PRIVACY_POLICY_VERSION": "2026-12-11",
        }
        proc = subprocess.run(
            [
                str(DEPLOY_SCRIPT),
                "--app",
                "bash-fallback-app",
                "--region",
                "mad",
                "--volume-name",
                "bash_vol",
                "--volume-size",
                "3",
                "--volume-auto-extend-threshold",
                "0",
                "--volume-auto-extend-increment",
                "2",
                "--volume-auto-extend-limit",
                "8",
                "--vm-memory",
                "16gb",
                "--vm-cpu-kind",
                "performance",
                "--vm-cpus",
                "8",
                "--auto-stop-machines",
                "off",
                "--auto-start-machines",
                "false",
                "--min-machines-running",
                "1",
                "--concurrency-soft-limit",
                "30",
                "--concurrency-hard-limit",
                "60",
                "--rust-log",
                "apresentforall=debug",
                "--deploy-repo-url",
                "https://github.com/acme/bash-fallback",
                "--mail-provider",
                "disabled",
                "--skip-health-check",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Pure-Bash fallback failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        records = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        deploy_rec = [r for r in records if r["argv"] and r["argv"][0] == "deploy"][0]
        self.assertEqual(deploy_rec["config_mode"] & 0o077, 0)
        parsed = tomllib.loads(deploy_rec["config_contents"])
        self.assertEqual(parsed["app"], "bash-fallback-app")
        self.assertEqual(parsed["primary_region"], "mad")
        self.assertEqual(parsed["mounts"]["source"], "bash_vol")
        self.assertEqual(parsed["mounts"]["initial_size"], "3gb")
        self.assertEqual(parsed["mounts"]["auto_extend_size_threshold"], 0)
        self.assertEqual(parsed["mounts"]["auto_extend_size_increment"], "2gb")
        self.assertEqual(parsed["mounts"]["auto_extend_size_limit"], "8gb")
        self.assertEqual(parsed["vm"][0]["memory"], "16gb")
        self.assertEqual(parsed["vm"][0]["cpu_kind"], "performance")
        self.assertEqual(parsed["vm"][0]["cpus"], 8)
        self.assertEqual(parsed["http_service"]["auto_stop_machines"], "off")
        self.assertEqual(parsed["http_service"]["auto_start_machines"], False)
        self.assertEqual(parsed["http_service"]["min_machines_running"], 1)
        self.assertEqual(parsed["http_service"]["concurrency"]["soft_limit"], 30)
        self.assertEqual(parsed["http_service"]["concurrency"]["hard_limit"], 60)
        self.assertEqual(parsed["env"]["LEGAL_OPERATOR_NAME"], special_operator)
        self.assertEqual(parsed["env"]["LEGAL_OPERATOR_ADDRESS"], special_address)
        self.assertEqual(parsed["env"]["LEGAL_REGISTER_INFO"], "HRB 99999 B")
        self.assertEqual(parsed["env"]["LEGAL_VAT_ID"], "DE999999999")
        self.assertEqual(parsed["env"]["DEPLOY_REPO_URL"], "https://github.com/acme/bash-fallback")
        self.assertEqual(parsed["env"]["MAIL_PROVIDER"], "disabled")
        self.assertEqual(parsed["env"]["COOKIE_SECURE"], "true")

    def test_edge_cases_check_env_legal_custom_volume_500gb_clamp_and_origin_warn(self) -> None:
        import tomllib

        # 1. --check-env reports LEGAL_* as SET (custom) without echoing raw values
        secret_like_legal = "UniqueLegalName-DoNotEcho-98765"
        proc_chk, _ = self._run(
            ["--app", "apresentforall", "--region", "iad", "--check-env"],
            include_secrets=True,
            extra_env={"LEGAL_OPERATOR_NAME": secret_like_legal},
        )
        self.assertEqual(proc_chk.returncode, 0, proc_chk.stderr)
        self.assertIn("LEGAL_OPERATOR_NAME", proc_chk.stdout)
        self.assertIn("SET (custom)", proc_chk.stdout)
        self.assertNotIn(secret_like_legal, proc_chk.stdout + proc_chk.stderr)

        # 2. --volume-size 500 clamps default auto-extend limit to 500gb + custom --volume-name + origin mismatch [WARN]
        if self.log_file.exists():
            self.log_file.unlink()
        proc_500, recs_500 = self._run(
            [
                "--app",
                "big-circle",
                "--region",
                "iad",
                "--volume-name",
                "custom_data_vol",
                "--volume-size",
                "500",
                "--skip-health-check",
            ],
            include_secrets=True,
            extra_env={"APP_PUBLIC_URL": "https://gifts.custom-domain.example"},
        )
        self.assertEqual(proc_500.returncode, 0, proc_500.stderr)
        self.assertIn("APP_PUBLIC_URL origin differs from GOOGLE_REDIRECT_URI origin", proc_500.stderr)
        self.assertNotIn("https://gifts.custom-domain.example", proc_500.stdout + proc_500.stderr)
        vol_create = [r for r in recs_500 if r["argv"][:2] == ["volumes", "create"]][0]
        self.assertEqual(vol_create["argv"][2], "custom_data_vol")
        deploy_rec = [r for r in recs_500 if r["argv"] and r["argv"][0] == "deploy"][0]
        parsed = tomllib.loads(deploy_rec["config_contents"])
        self.assertEqual(parsed["mounts"]["initial_size"], "500gb")
        self.assertEqual(parsed["mounts"]["auto_extend_size_limit"], "500gb")

        # 3. Split-brain check with custom --volume-name aborts when active volume exists in another region
        if self.log_file.exists():
            self.log_file.unlink()
        proc_sb, recs_sb = self._run(
            [
                "--app",
                "big-circle",
                "--region",
                "mad",
                "--volume-name",
                "custom_data_vol",
                "--skip-health-check",
            ],
            include_secrets=True,
            extra_env={
                "MOCK_APP_EXISTS": "true",
                "MOCK_VOLUMES_JSON": json.dumps(
                    [{"id": "vol_1", "name": "custom_data_vol", "region": "iad", "state": "created"}]
                ),
            },
        )
        self.assertNotEqual(proc_sb.returncode, 0)
        self.assertEqual([r for r in recs_sb if r["argv"][:2] == ["volumes", "create"]], [])

    def test_workflow_summary_validates_app_name_before_printing_urls(self) -> None:
        workflow = WORKFLOW_FILE.read_text(encoding="utf-8")

        # Extract the bash script from the `Write deployment summary` step and execute it directly
        marker = "      - name: Write deployment summary"
        idx = workflow.index(marker)
        run_idx = workflow.index("        run: |\n", idx)
        raw_lines = workflow[run_idx + len("        run: |\n") :].splitlines()
        script_lines = []
        for line in raw_lines:
            if line and not line.startswith("          "):
                break
            script_lines.append(line[10:] if line.startswith("          ") else "")
        summary_script = "\n".join(script_lines) + "\n"

        # 1. Invalid APP_NAME omits URLs and never reflects payload
        summary_file = self.tmp_path / "step_summary_bad_app.md"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "APP_NAME": "Bad_App_Name!",
            "REGION": "iad",
            "VOLUME_SIZE_GB": "1",
            "FLY_ORG": "personal",
            "DRY_RUN": "true",
            "DEPLOY_OUTCOME": "failure",
        }
        proc = subprocess.run(["bash", "-c", summary_script], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"Summary script failed: stderr={proc.stderr}")
        summary_md = summary_file.read_text(encoding="utf-8")
        self.assertIn("failed DNS label validation", summary_md)
        self.assertNotIn("Bad_App_Name!", summary_md)

        # 2. Valid APP_NAME with malicious Markdown/HTML injection in FLY_ORG, REGION, VOLUME_SIZE_GB, DEPLOY_OUTCOME
        summary_inj = self.tmp_path / "step_summary_inj.md"
        for bad_vol in ("1`\n<img src=x>", "0", "501", "999999999999999999999"):
            if summary_inj.exists():
                summary_inj.unlink()
            env_inj = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GITHUB_STEP_SUMMARY": str(summary_inj),
                "APP_NAME": "apresentforall",
                "REGION": "iad`\n![x](https://evil.example)",
                "VOLUME_SIZE_GB": bad_vol,
                "FLY_ORG": "personal`\n\n[Click](https://evil.example)",
                "DRY_RUN": "false",
                "DEPLOY_OUTCOME": "failure`\n<details>pwn</details>",
            }
            proc_inj = subprocess.run(
                ["bash", "-c", summary_script], env=env_inj, capture_output=True, text=True, check=False
            )
            self.assertEqual(proc_inj.returncode, 0, f"Summary script failed for vol={bad_vol!r}: {proc_inj.stderr}")
            md = summary_inj.read_text(encoding="utf-8")
            self.assertIn("- **Status:** `unknown`", md)
            self.assertIn("- **Organization:** `(invalid)`", md)
            self.assertIn("- **Region:** `(invalid)`", md)
            self.assertIn("- **Persistent Volume:** `apfa_data` -> `/data` (`(invalid)`)", md)
            for payload in ("evil.example", "<img", "<details>", "[Click]"):
                self.assertNotIn(payload, md)

        # 3. Clean valid inputs render expected summary
        summary_ok = self.tmp_path / "step_summary_ok.md"
        env_ok = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_STEP_SUMMARY": str(summary_ok),
            "APP_NAME": "family-gifts",
            "REGION": "mad",
            "VOLUME_SIZE_GB": "2",
            "FLY_ORG": "personal",
            "DRY_RUN": "false",
            "DEPLOY_OUTCOME": "success",
        }
        proc_ok = subprocess.run(["bash", "-c", summary_script], env=env_ok, capture_output=True, text=True, check=False)
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        md_ok = summary_ok.read_text(encoding="utf-8")
        self.assertIn("- **Status:** `success`", md_ok)
        self.assertIn("- **Organization:** `personal`", md_ok)
        self.assertIn("- **Region:** `mad`", md_ok)
        self.assertIn("- **Persistent Volume:** `apfa_data` -> `/data` (`2 GB`)", md_ok)
        self.assertIn("| **Authorized Redirect URI** | `https://family-gifts.fly.dev/auth/google/callback` |", md_ok)

    def test_all_11_repo_var_config_vars_empty_whitespace_format_and_populated(self) -> None:
        import tomllib

        all_11_vars = (
            "MAIL_FROM",
            "MAIL_REPLY_TO",
            "APP_PUBLIC_URL",
            "LEGAL_OPERATOR_NAME",
            "LEGAL_OPERATOR_ADDRESS",
            "LEGAL_CONTACT_EMAIL",
            "LEGAL_DPO_EMAIL",
            "LEGAL_REGISTER_INFO",
            "LEGAL_VAT_ID",
            "LEGAL_JURISDICTION",
            "LEGAL_PRIVACY_POLICY_VERSION",
        )

        # 1. All 11 explicitly set to "" (exact GitHub Actions unset vars.X || secrets.X behavior)
        empty_env = {k: "" for k in all_11_vars}
        proc_chk, _ = self._run(
            ["--app", "apresentforall", "--region", "iad", "--check-env"],
            include_secrets=True,
            extra_env=empty_env,
        )
        self.assertEqual(proc_chk.returncode, 0, proc_chk.stderr)
        self.assertIn("MAIL_FROM:             NOT SET (optional)", proc_chk.stdout)
        self.assertIn("LEGAL_OPERATOR_NAME:           DEFAULT (fly.toml / optional)", proc_chk.stdout)

        if self.log_file.exists():
            self.log_file.unlink()
        proc_empty, recs_empty = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env=empty_env,
        )
        self.assertEqual(proc_empty.returncode, 0, proc_empty.stderr)
        secrets_stdin = [r for r in recs_empty if r["argv"][:2] == ["secrets", "import"]][0]["stdin"]
        for k in ("MAIL_FROM=", "MAIL_REPLY_TO=", "APP_PUBLIC_URL="):
            self.assertNotIn(k, secrets_stdin)
        parsed_empty = tomllib.loads([r for r in recs_empty if r["argv"] and r["argv"][0] == "deploy"][0]["config_contents"])
        self.assertEqual(parsed_empty["env"]["LEGAL_OPERATOR_NAME"], "A Present For All (Self-Hosted Instance)")
        self.assertNotIn("LEGAL_REGISTER_INFO", parsed_empty["env"])
        self.assertNotIn("LEGAL_VAT_ID", parsed_empty["env"])

        # 2. Whitespace-only treated as unset; space-padded valid values trimmed cleanly
        if self.log_file.exists():
            self.log_file.unlink()
        padded_env = {
            "MAIL_FROM": "   A Present For All <gifts@example.invalid>   ",
            "MAIL_REPLY_TO": "   reply@example.invalid   ",
            "APP_PUBLIC_URL": "   https://gifts.example.invalid   ",
            "LEGAL_OPERATOR_NAME": "   Jane Rivera   ",
            "LEGAL_OPERATOR_ADDRESS": "   ",  # whitespace-only -> treated as unset (keeps fly.toml default)
            "LEGAL_CONTACT_EMAIL": "   privacy@example.invalid   ",
            "LEGAL_DPO_EMAIL": "   ",
            "LEGAL_REGISTER_INFO": "   ",
            "LEGAL_VAT_ID": "   ",
            "LEGAL_JURISDICTION": "   Spain (GDPR, LSSI-CE)   ",
            "LEGAL_PRIVACY_POLICY_VERSION": "   2026-12-11   ",
        }
        proc_pad, recs_pad = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env=padded_env,
        )
        self.assertEqual(proc_pad.returncode, 0, f"stderr={proc_pad.stderr}")
        stdin_pad = [r for r in recs_pad if r["argv"][:2] == ["secrets", "import"]][0]["stdin"]
        self.assertIn("MAIL_FROM=A Present For All <gifts@example.invalid>\n", stdin_pad)
        self.assertIn("MAIL_REPLY_TO=reply@example.invalid\n", stdin_pad)
        self.assertIn("APP_PUBLIC_URL=https://gifts.example.invalid\n", stdin_pad)
        parsed_pad = tomllib.loads([r for r in recs_pad if r["argv"] and r["argv"][0] == "deploy"][0]["config_contents"])
        self.assertEqual(parsed_pad["env"]["LEGAL_OPERATOR_NAME"], "Jane Rivera")
        self.assertEqual(
            parsed_pad["env"]["LEGAL_OPERATOR_ADDRESS"],
            "Configured by instance operator via LEGAL_OPERATOR_ADDRESS",
        )
        self.assertEqual(parsed_pad["env"]["LEGAL_CONTACT_EMAIL"], "privacy@example.invalid")
        self.assertEqual(parsed_pad["env"]["LEGAL_DPO_EMAIL"], "")
        self.assertNotIn("LEGAL_REGISTER_INFO", parsed_pad["env"])
        self.assertNotIn("LEGAL_VAT_ID", parsed_pad["env"])

        # 2b. Angle-bracketed MAIL_FROM with empty display name (<email>) & special RFC local-part accepted (src/config.rs parity)
        if self.log_file.exists():
            self.log_file.unlink()
        proc_angle, recs_angle = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env={
                "MAIL_FROM": "   <gifts@example.invalid>   ",
                "LEGAL_CONTACT_EMAIL": "a+b&c'd@example.invalid",
            },
        )
        self.assertEqual(proc_angle.returncode, 0, f"stderr={proc_angle.stderr}")
        stdin_angle = [r for r in recs_angle if r["argv"][:2] == ["secrets", "import"]][0]["stdin"]
        self.assertIn("MAIL_FROM=<gifts@example.invalid>\n", stdin_angle)
        parsed_angle = tomllib.loads([r for r in recs_angle if r["argv"] and r["argv"][0] == "deploy"][0]["config_contents"])
        self.assertEqual(parsed_angle["env"]["LEGAL_CONTACT_EMAIL"], "a+b&c'd@example.invalid")

        # 3. Invalid formats & embedded control chars fail fast without echoing values
        bad_format_cases = [
            ("mail_from_no_domain", {"MAIL_FROM": "not-an-email"}),
            ("mail_from_stray_angle", {"MAIL_FROM": "Bad <Name> <gifts@example.invalid>"}),
            ("mail_from_empty_brackets", {"MAIL_FROM": "Name <>"}),
            ("mail_from_trailing_text", {"MAIL_FROM": "Name <a@example.invalid> trailing"}),
            ("mail_from_over_320", {"MAIL_FROM": ("A" * 305) + " <a@example.invalid>"}),
            ("mail_from_multibyte_over_320_bytes", {"MAIL_FROM": ("é" * 160) + " <a@example.invalid>"}),
            ("mail_from_spaces_and_tab", {"MAIL_FROM": "  \t  "}),
            ("mail_from_unicode_c1_nel", {"MAIL_FROM": "Gifts\u0085 <a@example.invalid>"}),
            ("mail_reply_to_display_name", {"MAIL_REPLY_TO": "Support <reply@example.invalid>"}),
            ("mail_reply_to_double_dot", {"MAIL_REPLY_TO": "a..b@example.invalid"}),
            ("legal_contact_non_ascii", {"LEGAL_CONTACT_EMAIL": "info@münchen.de"}),
            ("legal_contact_numeric_tld", {"LEGAL_CONTACT_EMAIL": "info@example.123"}),
            ("legal_contact_backslash", {"LEGAL_CONTACT_EMAIL": r"foo\bar@example.invalid"}),
            ("legal_dpo_bad_hyphen", {"LEGAL_DPO_EMAIL": "dpo@-example.com"}),
            ("legal_addr_multiline", {"LEGAL_OPERATOR_ADDRESS": "Line 1\nLine 2"}),
            ("legal_name_tab", {"LEGAL_OPERATOR_NAME": "Jane\tRivera"}),
            ("legal_name_spaces_and_newline", {"LEGAL_OPERATOR_NAME": "  \n  "}),
            ("legal_name_unicode_c1_nel", {"LEGAL_OPERATOR_NAME": "Jane\u0085Rivera"}),
        ]
        for label, bad_env in bad_format_cases:
            with self.subTest(case=label):
                if self.log_file.exists():
                    self.log_file.unlink()
                proc_bad, recs_bad = self._run(
                    ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
                    include_secrets=True,
                    extra_env=bad_env,
                )
                self.assertNotEqual(proc_bad.returncode, 0, f"Expected exit != 0 for {label}")
                self.assertEqual(recs_bad, [], f"flyctl must not be called for {label}")
                for bad_v in bad_env.values():
                    self.assertNotIn(bad_v, proc_bad.stdout + proc_bad.stderr)

        # 4. All 11 populated simultaneously: --dry-run and live deploy never echo raw values
        full_11 = {
            "MAIL_FROM": "Rivera Circle <gifts@rivera-unique.example>",
            "MAIL_REPLY_TO": "replies@rivera-unique.example",
            "APP_PUBLIC_URL": "https://gifts.rivera-unique.example",
            "LEGAL_OPERATOR_NAME": "Jane Rivera UniqueName",
            "LEGAL_OPERATOR_ADDRESS": "Calle Mayor 12, 28013 Madrid, Spain",
            "LEGAL_CONTACT_EMAIL": "legal@rivera-unique.example",
            "LEGAL_DPO_EMAIL": "dpo@rivera-unique.example",
            "LEGAL_REGISTER_INFO": "Registro Mercantil Madrid Tomo 12345",
            "LEGAL_VAT_ID": "ESB12345678",
            "LEGAL_JURISDICTION": "European Union (Spain — GDPR, LSSI-CE)",
            "LEGAL_PRIVACY_POLICY_VERSION": "2026-12-11-rev2",
        }
        proc_dry, _ = self._run(
            ["--app", "apresentforall", "--region", "iad", "--dry-run"],
            include_secrets=True,
            extra_env=full_11,
        )
        self.assertEqual(proc_dry.returncode, 0, proc_dry.stderr)
        for v in full_11.values():
            self.assertNotIn(v, proc_dry.stdout + proc_dry.stderr)

        if self.log_file.exists():
            self.log_file.unlink()
        proc_full, recs_full = self._run(
            ["--app", "apresentforall", "--region", "iad", "--skip-health-check"],
            include_secrets=True,
            extra_env=full_11,
        )
        self.assertEqual(proc_full.returncode, 0, proc_full.stderr)
        for v in full_11.values():
            self.assertNotIn(v, proc_full.stdout + proc_full.stderr)
        stdin_full = [r for r in recs_full if r["argv"][:2] == ["secrets", "import"]][0]["stdin"]
        for k in ("MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
            self.assertIn(f"{k}={full_11[k]}\n", stdin_full)
        parsed_full = tomllib.loads([r for r in recs_full if r["argv"] and r["argv"][0] == "deploy"][0]["config_contents"])
        for k in (
            "LEGAL_OPERATOR_NAME",
            "LEGAL_OPERATOR_ADDRESS",
            "LEGAL_CONTACT_EMAIL",
            "LEGAL_DPO_EMAIL",
            "LEGAL_REGISTER_INFO",
            "LEGAL_VAT_ID",
            "LEGAL_JURISDICTION",
            "LEGAL_PRIVACY_POLICY_VERSION",
        ):
            self.assertEqual(parsed_full["env"][k], full_11[k])

    def test_pqc_secrets_modes_fail_closed_pure_bash_and_workflow_guards(self) -> None:
        import base64
        import shutil
        import tomllib

        pq_hex = "0123456789abcdef" * 4
        pq_prev_b64 = base64.b64encode(bytes(range(32, 64))).decode("ascii")
        pq_b64url = base64.urlsafe_b64encode(bytes(range(64, 96))).decode("ascii").rstrip("=")

        # 1. Workflow forwards PQ_MASTER_KEY & PQ_PREVIOUS_MASTER_KEY strictly via secrets.* (never vars.*),
        #    and PQ_ENCRYPTION_MODE via vars.* || secrets.*, and never exposes them in summary step.
        workflow = WORKFLOW_FILE.read_text(encoding="utf-8")
        deploy_marker = "      - name: Deploy stateful app to Fly.io"
        summary_marker = "      - name: Write deployment summary"
        deploy_step = workflow[workflow.index(deploy_marker) : workflow.index(summary_marker)]
        deploy_env = deploy_step[: deploy_step.index("        run:")]
        summary_step = workflow[workflow.index(summary_marker) :]
        for secret_var in ("PQ_MASTER_KEY", "PQ_PREVIOUS_MASTER_KEY"):
            self.assertIn(f"{secret_var}: ${{{{ secrets.{secret_var} }}}}", deploy_env)
            self.assertNotIn(f"vars.{secret_var}", workflow)
            self.assertNotIn(secret_var, summary_step)
        self.assertIn("PQ_ENCRYPTION_MODE: ${{ vars.PQ_ENCRYPTION_MODE || secrets.PQ_ENCRYPTION_MODE }}", deploy_env)
        self.assertNotIn("PQ_ENCRYPTION_MODE", summary_step)
        rotation_settings = {
            "PQ_KEY_EPOCH": "64",
            "PQ_MIGRATE_ON_STARTUP": "true",
            "PQ_REENCRYPT_RETIRED_ON_STARTUP": "true",
        }
        for name in rotation_settings:
            self.assertIn(f"{name}: ${{{{ vars.{name} }}}}", deploy_env)

        # 2. Dockerfile builds & copies apfa_pqc_tool with root:root ownership
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("apfa_pqc_tool", dockerfile)
        self.assertIn("COPY --from=builder --chown=root:root /usr/src/apresentforall/target/release/apfa_pqc_tool /app/apfa_pqc_tool", dockerfile)

        # 3. Valid PQ_MASTER_KEY (hex) + PQ_PREVIOUS_MASTER_KEY (b64) + --pq-encryption-mode pq-hybrid-strict
        #    stages secrets via stdin ONLY (never stdout/stderr/argv) and writes PQ_ENCRYPTION_MODE into [env].
        proc_ok, recs_ok = self._run(
            [
                "--app",
                "pq-gifts-app",
                "--region",
                "mad",
                "--pq-encryption-mode",
                "pq-hybrid-strict",
                "--skip-health-check",
            ],
            include_secrets=True,
            extra_env={
                "PQ_MASTER_KEY": pq_hex,
                "PQ_PREVIOUS_MASTER_KEY": pq_prev_b64,
                **rotation_settings,
            },
        )
        self.assertEqual(proc_ok.returncode, 0, f"stderr={proc_ok.stderr}")
        combined_ok = proc_ok.stdout + "\n" + proc_ok.stderr
        for secret in (pq_hex, pq_prev_b64):
            self.assertNotIn(secret, combined_ok)
            for rec in recs_ok:
                self.assertNotIn(secret, " ".join(rec["argv"]))
        secrets_rec = [r for r in recs_ok if r["argv"][:2] == ["secrets", "import"]][0]
        self.assertIn(f"PQ_MASTER_KEY={pq_hex}\n", secrets_rec["stdin"])
        self.assertIn(f"PQ_PREVIOUS_MASTER_KEY={pq_prev_b64}\n", secrets_rec["stdin"])
        deploy_rec = [r for r in recs_ok if r["argv"] and r["argv"][0] == "deploy"][0]
        parsed_ok = tomllib.loads(deploy_rec["config_contents"])
        self.assertEqual(parsed_ok["env"]["PQ_ENCRYPTION_MODE"], "pq-hybrid-strict")
        for rec in recs_ok:
            self.assertEqual(rec["inherited_keys"], [])
        for name, value in rotation_settings.items():
            self.assertEqual(parsed_ok["env"][name], value)
        for key in ("PQ_MASTER_KEY", "PQ_PREVIOUS_MASTER_KEY"):
            self.assertNotIn(key, parsed_ok["env"])
        self.assertIn("Post-Quantum Storage (X-Wing):      ENABLED (pq-hybrid-strict)", proc_ok.stdout)
        self.assertIn("remove PQ_PREVIOUS_MASTER_KEY", proc_ok.stdout)

        # 4. --dry-run with base64url key redacts PQ secrets and never leaks raw key
        if self.log_file.exists():
            self.log_file.unlink()
        proc_dry, recs_dry = self._run(
            ["--app", "pq-gifts-app", "--region", "iad", "--dry-run"],
            include_secrets=True,
            extra_env={"PQ_MASTER_KEY": pq_b64url, **rotation_settings},
        )
        self.assertEqual(proc_dry.returncode, 0, proc_dry.stderr)
        self.assertEqual(recs_dry, [])
        self.assertIn("PQ_MASTER_KEY=<REDACTED>", proc_dry.stdout)
        for name, value in rotation_settings.items():
            self.assertIn(f"{name}={value}", proc_dry.stdout)
        self.assertNotIn(pq_b64url, proc_dry.stdout + proc_dry.stderr)

        # 5. Pure-Bash fallback (no python3 on PATH) renders PQ_ENCRYPTION_MODE and validates PQ_MASTER_KEY
        no_py_bin = self.tmp_path / "no_python_bin_pqc"
        no_py_bin.mkdir(exist_ok=True)
        for tool in ("bash", "cat", "chmod", "cp", "dirname", "env", "jq", "mktemp", "printf", "rm", "sed", "tr", "uname", "mkdir"):
            found = shutil.which(tool)
            if found:
                target = no_py_bin / tool
                if not target.exists():
                    target.symlink_to(found)
        real_python = shutil.which("python3")
        assert real_python is not None
        mock_flyctl_abs = self.tmp_path / "mock_flyctl_pqc_bash.py"
        mock_flyctl_abs.write_text(
            MOCK_FLYCTL_SCRIPT.replace("#!/usr/bin/env python3", f"#!{real_python}", 1),
            encoding="utf-8",
        )
        mock_flyctl_abs.chmod(0o755)
        if self.log_file.exists():
            self.log_file.unlink()
        env_bash = {
            "PATH": str(no_py_bin),
            "FLYCTL_BIN": str(mock_flyctl_abs),
            "MOCK_FLYCTL_LOG": str(self.log_file),
            "FLY_API_TOKEN": TEST_FLY_TOKEN,
            "GOOGLE_CLIENT_ID": TEST_GOOGLE_CLIENT_ID,
            "GOOGLE_CLIENT_SECRET": TEST_GOOGLE_CLIENT_SECRET,
            "PQ_MASTER_KEY": pq_hex,
            "PQ_ENCRYPTION_MODE": "pq-hybrid",
            **rotation_settings,
        }
        proc_bash = subprocess.run(
            [str(DEPLOY_SCRIPT), "--app", "pq-bash-app", "--region", "iad", "--skip-health-check"],
            cwd=str(REPO_ROOT),
            env=env_bash,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_bash.returncode, 0, f"Pure-Bash PQC failed:\n{proc_bash.stderr}")
        recs_bash = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        deploy_bash = [r for r in recs_bash if r["argv"] and r["argv"][0] == "deploy"][0]
        self.assertEqual(tomllib.loads(deploy_bash["config_contents"])["env"]["PQ_ENCRYPTION_MODE"], "pq-hybrid")
        self.assertNotIn(pq_hex, proc_bash.stdout + proc_bash.stderr)
        for name, value in rotation_settings.items():
            self.assertEqual(tomllib.loads(deploy_bash["config_contents"])["env"][name], value)

        # Detect equal decoded bytes even when base64 uses several distinct characters.
        for encode in (base64.b64encode, lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")):
            for raw, valid in ((b"\xfb" * 32, False), (b"\xfb" * 31 + b"\xfc", True)):
                key = encode(raw).decode("ascii")
                checked = subprocess.run(
                    ["bash", "-x", str(DEPLOY_SCRIPT), "--check-env"],
                    env={**env_bash, "PQ_MASTER_KEY": key},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(checked.returncode == 0, valid)
                self.assertNotIn(key, checked.stdout + checked.stderr)

        # 6. Fail-closed & malformed key guards
        bad_pqc_cases = [
            ("mode_strict_without_key", ["--pq-encryption-mode", "pq-hybrid-strict"], {}),
            ("mode_hybrid_without_key", ["--pq-encryption-mode", "pq-hybrid"], {}),
            ("bad_mode", ["--pq-encryption-mode", "plaintext-only"], {}),
            ("prev_without_master", [], {"PQ_PREVIOUS_MASTER_KEY": pq_hex}),
            ("prev_with_disabled", ["--pq-encryption-mode", "disabled"], {"PQ_MASTER_KEY": pq_hex, "PQ_PREVIOUS_MASTER_KEY": pq_prev_b64}),
            ("short_master_key", [], {"PQ_MASTER_KEY": "deadbeef"}),
            ("all_zero_hex_key", [], {"PQ_MASTER_KEY": "00" * 32}),
            ("repeated_byte_hex_key", [], {"PQ_MASTER_KEY": "aa" * 32}),
            ("padded_space_master_key", [], {"PQ_MASTER_KEY": f" {pq_hex} "}),
            ("newline_in_master_key", [], {"PQ_MASTER_KEY": f"{pq_hex}\nINJECTED=1"}),
            ("non_idempotent_rotate_flag", [], {"PQ_ROTATE_KEY_ON_STARTUP": "true"}),
            ("too_many_epochs", [], {"PQ_MASTER_KEY": pq_hex, "PQ_KEY_EPOCH": "65"}),
            ("epoch_without_key", [], {"PQ_KEY_EPOCH": "2"}),
            ("malformed_migration", [], {"PQ_MASTER_KEY": pq_hex, "PQ_MIGRATE_ON_STARTUP": "typo"}),
            ("strict_requires_explicit_migration", ["--pq-encryption-mode", "pq-hybrid-strict"], {"PQ_MASTER_KEY": pq_hex, "PQ_REENCRYPT_RETIRED_ON_STARTUP": "true"}),
            ("conflicting_migration", [], {**rotation_settings, "PQ_MASTER_KEY": pq_hex, "PQ_MIGRATE_ON_STARTUP": "false"}),
        ]
        for label, extra_args, extra_env in bad_pqc_cases:
            with self.subTest(case=label):
                if self.log_file.exists():
                    self.log_file.unlink()
                proc_bad, recs_bad = self._run(
                    ["--app", "apresentforall", "--region", "iad", "--skip-health-check", *extra_args],
                    include_secrets=True,
                    extra_env=extra_env,
                )
                self.assertNotEqual(proc_bad.returncode, 0, f"Expected failure for {label}")
                self.assertEqual(recs_bad, [], f"flyctl must not be invoked for {label}")
                for v in extra_env.values():
                    if len(v) > 8:
                        self.assertNotIn(v, proc_bad.stdout + proc_bad.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
