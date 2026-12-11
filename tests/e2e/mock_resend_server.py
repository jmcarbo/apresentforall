"""
Local Resend REST API Mock Server & Mail-Enabled Rust Server Harness for E2E Tests.

Implements the real Resend wire protocol (`POST /emails`):
  - Verifies `Authorization: Bearer <expected_key>`
  - Records `Idempotency-Key`, `from`, `to`, `reply_to`, `subject`, `html`, `text`, `tags`
  - Returns HTTP 200 `{ "id": "re_mock_0001" }` with deterministic incrementing IDs
  - Exposes local inspection & rendering endpoints:
      * GET  /_mock/messages         -> JSON list of all captured Resend deliveries
      * POST /_mock/reset            -> Clears captured deliveries and resets ID counter
      * GET  /_mock/render/<index>   -> Serves the EXACT captured HTML email body for Chromium screenshots
      * GET  /_mock/render/id/<id>   -> Serves the EXACT captured HTML email body by Resend message ID

Also provides `MailRustAppServer`, a hermetic subclass of `RustAppServer` that injects
custom mail environment variables (or cleanly disables mail) without modifying `harness.py`.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from playwright.sync_api import Page

from harness import REPO_ROOT, STATIC_DIR, RustAppServer


MAIL_ENV_KEYS_TO_SCRUB = (
    "MAIL_PROVIDER",
    "RESEND_API_KEY",
    "RESEND_API_BASE_URL",
    "MAIL_FROM",
    "MAIL_REPLY_TO",
    "APP_PUBLIC_URL",
    "MAIL_ALLOW_LOCAL_ENDPOINT",
)


class MockResendState:
    """Thread-safe capture store for local Resend API deliveries."""

    def __init__(self, expected_api_key: str) -> None:
        self.expected_api_key = expected_api_key
        self._lock = threading.Lock()
        self._counter = 0
        self.messages: list[dict[str, Any]] = []
        self.auth_failures: list[dict[str, Any]] = []

    def reset(self) -> None:
        with self._lock:
            self._counter = 0
            self.messages.clear()
            self.auth_failures.clear()

    def record_auth_failure(self, auth_header: str | None, path: str) -> None:
        with self._lock:
            self.auth_failures.append(
                {
                    "path": path,
                    "has_auth_header": bool(auth_header),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            )

    def record_delivery(
        self,
        *,
        payload: dict[str, Any],
        idempotency_key: str | None,
        user_agent: str | None,
    ) -> dict[str, Any]:
        with self._lock:
            self._counter += 1
            msg_id = f"re_mock_{self._counter:04d}"
            index = len(self.messages)

            raw_tags = payload.get("tags") or []
            tag_map: dict[str, str] = {}
            if isinstance(raw_tags, list):
                for item in raw_tags:
                    if isinstance(item, dict) and "name" in item and "value" in item:
                        tag_map[str(item["name"])] = str(item["value"])

            to_field = payload.get("to")
            if isinstance(to_field, str):
                to_list = [to_field]
            elif isinstance(to_field, list):
                to_list = [str(x) for x in to_field]
            else:
                to_list = []

            record: dict[str, Any] = {
                "index": index,
                "id": msg_id,
                "status_code": 200,
                "method": "POST",
                "path": "/emails",
                "received_at": datetime.now(timezone.utc).isoformat(),
                "authorization_verified": True,
                "authorization_redacted": "Bearer [REDACTED]",
                "idempotency_key": idempotency_key or "",
                "user_agent": user_agent or "",
                "from": str(payload.get("from") or ""),
                "to": to_list,
                "reply_to": payload.get("reply_to"),
                "subject": str(payload.get("subject") or ""),
                "html": str(payload.get("html") or ""),
                "text": str(payload.get("text") or ""),
                "tags": raw_tags,
                "tag_map": tag_map,
                "event": tag_map.get("event", ""),
                "group_id": tag_map.get("group_id", ""),
            }
            self.messages.append(record)
            return record

    def snapshot_messages(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(m) for m in self.messages]

    def snapshot_auth_failures(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(f) for f in self.auth_failures]

    def get_by_index(self, idx: int) -> dict[str, Any] | None:
        with self._lock:
            if 0 <= idx < len(self.messages):
                return dict(self.messages[idx])
            return None

    def get_by_id(self, msg_id: str) -> dict[str, Any] | None:
        with self._lock:
            for m in self.messages:
                if m["id"] == msg_id:
                    return dict(m)
            return None


def _make_handler(state: MockResendState) -> type[BaseHTTPRequestHandler]:
    class MockResendHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep E2E test stdout clean
            pass

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, status: int, html_body: str) -> None:
            raw = html_body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return b""
            return self.rfile.read(length)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/_mock/messages":
                msgs = state.snapshot_messages()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "count": len(msgs),
                        "messages": msgs,
                        "auth_failures": state.snapshot_auth_failures(),
                    },
                )
                return

            if path.startswith("/_mock/render/id/"):
                msg_id = path[len("/_mock/render/id/") :].strip("/")
                rec = state.get_by_id(msg_id)
                if rec is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown message id: {msg_id}"})
                    return
                self._send_html(HTTPStatus.OK, rec["html"])
                return

            if path.startswith("/_mock/render/"):
                raw_idx = path[len("/_mock/render/") :].strip("/")
                try:
                    idx = int(raw_idx)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid index: {raw_idx}"})
                    return
                rec = state.get_by_index(idx)
                if rec is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"No message at index {idx}"})
                    return
                self._send_html(HTTPStatus.OK, rec["html"])
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"name": "not_found", "message": f"Unknown path {path}"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            raw_body = self._read_body()

            if path == "/_mock/reset":
                state.reset()
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path == "/emails":
                auth_header = self.headers.get("Authorization")
                expected_header = f"Bearer {state.expected_api_key}"
                if auth_header != expected_header:
                    state.record_auth_failure(auth_header, path)
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {
                            "statusCode": 401,
                            "name": "validation_error",
                            "message": "API key is invalid",
                        },
                    )
                    return

                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "statusCode": 400,
                            "name": "validation_error",
                            "message": f"Malformed JSON payload: {exc}",
                        },
                    )
                    return

                if not isinstance(payload, dict) or not payload.get("from") or not payload.get("to") or not payload.get("subject"):
                    self._send_json(
                        HTTPStatus.UNPROCESSABLE_ENTITY,
                        {
                            "statusCode": 422,
                            "name": "validation_error",
                            "message": "Missing required Resend fields (from, to, subject)",
                        },
                    )
                    return

                rec = state.record_delivery(
                    payload=payload,
                    idempotency_key=self.headers.get("Idempotency-Key"),
                    user_agent=self.headers.get("User-Agent"),
                )
                self._send_json(HTTPStatus.OK, {"id": rec["id"]})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"name": "not_found", "message": f"Unknown path {path}"})

    return MockResendHandler


class MockResendServer:
    """Lifecycle wrapper around the local Resend REST API HTTP mock server."""

    def __init__(
        self,
        expected_api_key: str = "fake-e2e-resend-key",
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.expected_api_key = expected_api_key
        self.host = host
        self.state = MockResendState(expected_api_key=expected_api_key)
        self._httpd = ThreadingHTTPServer((host, port), _make_handler(self.state))
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def render_url(self, index_or_id: int | str) -> str:
        if isinstance(index_or_id, int):
            return f"{self.base_url}/_mock/render/{index_or_id}"
        return f"{self.base_url}/_mock/render/id/{index_or_id}"

    def start(self) -> "MockResendServer":
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="mock-resend-server",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def reset(self) -> None:
        self.state.reset()

    def get_messages(self) -> list[dict[str, Any]]:
        return self.state.snapshot_messages()

    def wait_for_message(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        *,
        timeout_s: float = 6.0,
        description: str = "matching Resend delivery",
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for msg in self.state.snapshot_messages():
                if predicate(msg):
                    return msg
            time.sleep(0.05)
        captured = [
            {"id": m["id"], "event": m["event"], "to": m["to"], "subject": m["subject"]}
            for m in self.state.snapshot_messages()
        ]
        raise TimeoutError(
            f"Timed out waiting for {description}. Captured deliveries: {json.dumps(captured, indent=2)}"
        )

    def wait_for_messages(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        min_count: int,
        *,
        timeout_s: float = 6.0,
        description: str = "matching Resend deliveries",
    ) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            matched = [m for m in self.state.snapshot_messages() if predicate(m)]
            if len(matched) >= min_count:
                return matched
            time.sleep(0.05)
        captured = [
            {"id": m["id"], "event": m["event"], "to": m["to"], "subject": m["subject"]}
            for m in self.state.snapshot_messages()
        ]
        raise TimeoutError(
            f"Timed out waiting for {min_count} {description}. Captured deliveries: {json.dumps(captured, indent=2)}"
        )


class MailRustAppServer(RustAppServer):
    """Hermetic subclass of `RustAppServer` supporting Resend or Disabled mail config."""

    def __init__(
        self,
        data_dir: Path,
        oauth_auth_url: str,
        oauth_token_url: str,
        oauth_userinfo_url: str,
        *,
        extra_env: dict[str, str] | None = None,
        client_id: str = "test-google-client-id",
        client_secret: str = "test-google-client-secret",
        port: int | None = None,
    ) -> None:
        super().__init__(
            data_dir=data_dir,
            oauth_auth_url=oauth_auth_url,
            oauth_token_url=oauth_token_url,
            oauth_userinfo_url=oauth_userinfo_url,
            client_id=client_id,
            client_secret=client_secret,
            port=port,
        )
        self.extra_env = dict(extra_env or {})

    def use_immediate_mail(self, page: Page) -> None:
        """Select individual notifications in scenarios that exercise single-event templates."""
        url = f"{self.base_url}/api/mail/preferences"
        prefs = page.request.get(url).json()["preferences"]
        prefs["grouping"] = "immediate"
        response = page.request.put(url, headers={"X-Requested-With": "fetch"}, data=prefs)
        assert response.ok and response.json()["preferences"]["grouping"] == "immediate"

    def start(self) -> "MailRustAppServer":
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for key in MAIL_ENV_KEYS_TO_SCRUB:
            env.pop(key, None)
        env.update(
            {
                "HOST": self.host,
                "PORT": str(self.port),
                "DATA_DIR": str(self.data_dir),
                "STATIC_DIR": str(STATIC_DIR),
                "ALLOW_PRIVATE_SCRAPE_URLS": "true",
                "GOOGLE_AUTH_URL": self.oauth_auth_url,
                "GOOGLE_TOKEN_URL": self.oauth_token_url,
                "GOOGLE_USERINFO_URL": self.oauth_userinfo_url,
                "GOOGLE_CLIENT_ID": self.client_id,
                "GOOGLE_CLIENT_SECRET": self.client_secret,
                "GOOGLE_REDIRECT_URI": f"{self.base_url}/auth/google/callback",
                "APP_PUBLIC_URL": self.base_url,
                "RUST_LOG": "apresentforall=info,tower_http=info",
            }
        )
        env.update(self.extra_env)
        log_file = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [str(self.binary)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        self._log_file = log_file
        self._wait_for_health()
        return self
