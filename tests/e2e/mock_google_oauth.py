"""
Local Google-OAuth2-compatible Authorization Code + PKCE (S256) Test Identity Provider.

Implements:
  - GET  /oauth/authorize        -> Realistic Google Sign-In Account Chooser HTML
  - GET  /oauth/authorize/select -> Issues one-time code and 302-redirects to redirect_uri
  - POST /oauth/token            -> Validates client credentials, code, redirect_uri, and PKCE S256
  - GET  /oauth/userinfo         -> Validates Bearer token and returns OIDC userinfo JSON
  - GET  /avatars/<user>.svg     -> Crisp editorial SVG avatars for Alice, Bob, and Carol
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse


TEST_USERS: dict[str, dict[str, str]] = {
    "alice": {
        "key": "alice",
        "sub": "google-sub-alice-001",
        "name": "Alice Rivera",
        "email": "alice.rivera@example.com",
        "initials": "AR",
        "bg": "#FCEEE9",
        "accent": "#B8421B",
        "ring": "#EAC0B0",
        "role_hint": "Gift circle host",
    },
    "bob": {
        "key": "bob",
        "sub": "google-sub-bob-002",
        "name": "Bob Chen",
        "email": "bob.chen@example.com",
        "initials": "BC",
        "bg": "#EAF4EE",
        "accent": "#246342",
        "ring": "#BFE0CD",
        "role_hint": "Circle member",
    },
    "carol": {
        "key": "carol",
        "sub": "google-sub-carol-003",
        "name": "Carol Patel",
        "email": "carol.patel@example.com",
        "initials": "CP",
        "bg": "#EEF2F8",
        "accent": "#2C436E",
        "ring": "#C7D4EA",
        "role_hint": "Circle member",
    },
}


def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def render_avatar_svg(user: dict[str, str]) -> str:
    bg = user["bg"]
    accent = user["accent"]
    ring = user["ring"]
    initials = html.escape(user["initials"])
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128" role="img" aria-label="{html.escape(user['name'])}">
  <rect width="128" height="128" rx="64" fill="{bg}"/>
  <circle cx="64" cy="64" r="60" fill="none" stroke="{ring}" stroke-width="4"/>
  <circle cx="64" cy="48" r="20" fill="{accent}" opacity="0.16"/>
  <path d="M26 112c6-20 21-30 38-30s32 10 38 30" fill="{accent}" opacity="0.14"/>
  <text x="64" y="75" text-anchor="middle" font-family="Georgia, 'Times New Roman', serif" font-size="40" font-weight="700" fill="{accent}" letter-spacing="-1">{initials}</text>
</svg>
"""


def render_chooser_html(tx_id: str, client_id: str, base_url: str) -> str:
    cards_html = []
    for key in ("alice", "bob", "carol"):
        user = TEST_USERS[key]
        select_url = f"/oauth/authorize/select?{urlencode({'tx': tx_id, 'user': key})}"
        cards_html.append(
            f"""
            <a class="account-row" href="{html.escape(select_url)}" data-testid="oauth-user-{key}">
              <img class="account-avatar" src="{html.escape(base_url)}/avatars/{key}.svg" alt="{html.escape(user['name'])} avatar" width="44" height="44" />
              <div class="account-meta">
                <div class="account-name">{html.escape(user['name'])}</div>
                <div class="account-email">{html.escape(user['email'])}</div>
              </div>
              <span class="account-chevron" aria-hidden="true">→</span>
            </a>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in – Google Accounts</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><circle cx='12' cy='12' r='10' fill='%234285F4'/></svg>">
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: #F0F4F9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      color: #1F1F1F;
    }}
    .card {{
      width: 100%;
      max-width: 448px;
      background: #FFFFFF;
      border-radius: 20px;
      padding: 36px 32px 28px;
      box-shadow: 0 4px 24px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.05);
      border: 1px solid #E3E7EE;
    }}
    .g-header {{
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      margin-bottom: 24px;
    }}
    .g-logo {{
      width: 44px;
      height: 44px;
      margin-bottom: 12px;
    }}
    h1 {{
      margin: 0 0 6px;
      font-size: 24px;
      font-weight: 500;
      color: #1F1F1F;
    }}
    .subtitle {{
      margin: 0;
      font-size: 15px;
      color: #444746;
    }}
    .subtitle strong {{
      color: #0B57D0;
      font-weight: 600;
    }}
    .account-list {{
      display: flex;
      flex-direction: column;
      border-top: 1px solid #E8EAED;
    }}
    .account-row {{
      display: flex;
      align-items: center;
      gap: 14px;
      padding: 14px 12px;
      border-bottom: 1px solid #E8EAED;
      text-decoration: none;
      color: inherit;
      border-radius: 10px;
      transition: background 140ms ease;
    }}
    .account-row:hover, .account-row:focus-visible {{
      background: #F4F8FF;
      outline: 2px solid #0B57D0;
      outline-offset: -2px;
    }}
    .account-avatar {{
      width: 44px;
      height: 44px;
      border-radius: 9999px;
      flex-shrink: 0;
    }}
    .account-meta {{
      flex: 1;
      min-width: 0;
    }}
    .account-name {{
      font-size: 15px;
      font-weight: 600;
      color: #1F1F1F;
    }}
    .account-email {{
      font-size: 13px;
      color: #5F6368;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .account-chevron {{
      color: #5F6368;
      font-size: 16px;
    }}
    .oauth-footer {{
      margin-top: 20px;
      font-size: 12px;
      color: #5F6368;
      line-height: 1.5;
      text-align: center;
    }}
    .oauth-footer code {{
      white-space: nowrap;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11.5px;
      background: #F1F3F4;
      padding: 1px 6px;
      border-radius: 4px;
    }}
    .pkce-pill {{
      display: inline-block;
      margin-top: 8px;
      padding: 3px 10px;
      border-radius: 999px;
      background: #E8F0FE;
      color: #174EA6;
      font-weight: 600;
      font-size: 11px;
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="g-header">
      <svg class="g-logo" viewBox="0 0 24 24" aria-hidden="true">
        <path fill="#4285F4" d="M23.745 12.27c0-.79-.07-1.54-.19-2.27h-11.3v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"/>
        <path fill="#34A853" d="M12.255 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96h-3.98v3.09C3.515 21.3 7.565 24 12.255 24z"/>
        <path fill="#FBBC05" d="M5.525 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62h-3.98a11.86 11.86 0 0 0 0 10.76l3.98-3.09z"/>
        <path fill="#EA4335" d="M12.255 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C18.205 1.19 15.495 0 12.255 0c-4.69 0-8.74 2.7-10.71 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"/>
      </svg>
      <h1>Choose an account</h1>
      <p class="subtitle">to continue to <strong>A Present For All</strong></p>
    </div>

    <div class="account-list" role="list">
      {"".join(cards_html)}
    </div>

    <div class="oauth-footer">
      OAuth 2.0 Authorization Code Flow · Client <code>{html.escape(client_id)}</code><br/>
      <span class="pkce-pill">PKCE S256 Verified</span>
    </div>
  </main>
</body>
</html>
"""


class MockGoogleOAuthState:
    def __init__(self, expected_client_id: str, expected_client_secret: str) -> None:
        self.expected_client_id = expected_client_id
        self.expected_client_secret = expected_client_secret
        self.lock = threading.Lock()
        self.pending_txs: dict[str, dict[str, str]] = {}
        self.auth_codes: dict[str, dict[str, Any]] = {}
        self.access_tokens: dict[str, str] = {}
        self.stats: dict[str, int] = {
            "authorize_requests": 0,
            "codes_issued": 0,
            "token_exchanges": 0,
            "pkce_verified": 0,
            "userinfo_requests": 0,
        }


class MockGoogleOAuthServer:
    """Thread-safe local Google OAuth 2.0 + PKCE (S256) server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        client_id: str = "test-google-client-id",
        client_secret: str = "test-google-client-secret",
    ) -> None:
        self.host = host
        self.state = MockGoogleOAuthState(client_id, client_secret)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._requested_port = port

    @property
    def port(self) -> int:
        assert self._httpd is not None, "Server not started"
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def auth_url(self) -> str:
        return f"{self.base_url}/oauth/authorize"

    @property
    def token_url(self) -> str:
        return f"{self.base_url}/oauth/token"

    @property
    def userinfo_url(self) -> str:
        return f"{self.base_url}/oauth/userinfo"

    def start(self) -> "MockGoogleOAuthServer":
        oauth_state = self.state
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_html(self, status: int, body: str) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _issue_code_and_redirect(self, tx: dict[str, str], user_key: str) -> None:
                code = f"authcode-{secrets.token_urlsafe(24)}"
                with oauth_state.lock:
                    oauth_state.auth_codes[code] = {
                        "user_key": user_key,
                        "client_id": tx["client_id"],
                        "redirect_uri": tx["redirect_uri"],
                        "code_challenge": tx["code_challenge"],
                        "used": False,
                    }
                    oauth_state.stats["codes_issued"] += 1

                sep = "&" if "?" in tx["redirect_uri"] else "?"
                target = f"{tx['redirect_uri']}{sep}{urlencode({'code': code, 'state': tx['state']})}"
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", target)
                self.end_headers()

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)

                if path == "/health":
                    self._send_json(HTTPStatus.OK, {"status": "ok", "stats": oauth_state.stats})
                    return

                if path == "/favicon.ico":
                    self.send_response(HTTPStatus.NO_CONTENT)
                    self.end_headers()
                    return

                if path.startswith("/avatars/") and path.endswith(".svg"):
                    key = path[len("/avatars/") : -len(".svg")]
                    user = TEST_USERS.get(key)
                    if not user:
                        self.send_error(HTTPStatus.NOT_FOUND, "Unknown avatar")
                        return
                    svg = render_avatar_svg(user).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.send_header("Content-Length", str(len(svg)))
                    self.end_headers()
                    self.wfile.write(svg)
                    return

                if path == "/oauth/authorize":
                    client_id = (query.get("client_id") or [""])[0]
                    redirect_uri = (query.get("redirect_uri") or [""])[0]
                    response_type = (query.get("response_type") or [""])[0]
                    state_param = (query.get("state") or [""])[0]
                    code_challenge = (query.get("code_challenge") or [""])[0]
                    code_challenge_method = (query.get("code_challenge_method") or [""])[0]
                    login_hint = (query.get("login_hint") or [""])[0].strip().lower()

                    if client_id != oauth_state.expected_client_id:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_client"})
                        return
                    if response_type != "code" or not redirect_uri or not state_param:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
                        return
                    if code_challenge_method != "S256" or not code_challenge:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "invalid_request", "error_description": "PKCE S256 required"},
                        )
                        return

                    tx_id = secrets.token_urlsafe(20)
                    tx_record = {
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "state": state_param,
                        "code_challenge": code_challenge,
                    }
                    with oauth_state.lock:
                        oauth_state.pending_txs[tx_id] = tx_record
                        oauth_state.stats["authorize_requests"] += 1

                    if login_hint in TEST_USERS:
                        with oauth_state.lock:
                            oauth_state.pending_txs.pop(tx_id, None)
                        self._issue_code_and_redirect(tx_record, login_hint)
                        return

                    page = render_chooser_html(tx_id, client_id, server_ref.base_url)
                    self._send_html(HTTPStatus.OK, page)
                    return

                if path == "/oauth/authorize/select":
                    tx_id = (query.get("tx") or [""])[0]
                    user_key = (query.get("user") or [""])[0].strip().lower()
                    if user_key not in TEST_USERS:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unknown_user"})
                        return
                    with oauth_state.lock:
                        tx = oauth_state.pending_txs.pop(tx_id, None)
                    if not tx:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "expired_or_invalid_tx"})
                        return
                    self._issue_code_and_redirect(tx, user_key)
                    return

                if path == "/oauth/userinfo":
                    auth_header = self.headers.get("Authorization", "")
                    if not auth_header.startswith("Bearer "):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "missing_bearer_token"})
                        return
                    token = auth_header[len("Bearer ") :].strip()
                    with oauth_state.lock:
                        user_key = oauth_state.access_tokens.get(token)
                        if user_key:
                            oauth_state.stats["userinfo_requests"] += 1
                    if not user_key:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_token"})
                        return
                    user = TEST_USERS[user_key]
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "sub": user["sub"],
                            "email": user["email"],
                            "email_verified": user.get("email_verified", True),
                            "name": user["name"],
                            "picture": f"{server_ref.base_url}/avatars/{user_key}.svg",
                        },
                    )
                    return

                self.send_error(HTTPStatus.NOT_FOUND, "Not found")

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path != "/oauth/token":
                    self.send_error(HTTPStatus.NOT_FOUND, "Not found")
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8")
                form = {k: v[0] for k, v in parse_qs(raw_body).items() if v}

                grant_type = form.get("grant_type", "")
                code = form.get("code", "")
                client_id = form.get("client_id", "")
                client_secret = form.get("client_secret", "")
                redirect_uri = form.get("redirect_uri", "")
                code_verifier = form.get("code_verifier", "")

                if grant_type != "authorization_code":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unsupported_grant_type"})
                    return
                if (
                    client_id != oauth_state.expected_client_id
                    or client_secret != oauth_state.expected_client_secret
                ):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_client"})
                    return

                with oauth_state.lock:
                    record = oauth_state.auth_codes.get(code)
                    if not record or record["used"]:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_grant"})
                        return
                    if (
                        record["client_id"] != client_id
                        or record["redirect_uri"] != redirect_uri
                    ):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_grant"})
                        return
                    expected_challenge = record["code_challenge"]
                    computed_challenge = compute_s256_challenge(code_verifier)
                    if not code_verifier or not secrets.compare_digest(
                        computed_challenge, expected_challenge
                    ):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "invalid_grant", "error_description": "PKCE verification failed"},
                        )
                        return

                    record["used"] = True
                    access_token = f"ya29.mock-{secrets.token_urlsafe(24)}"
                    oauth_state.access_tokens[access_token] = record["user_key"]
                    oauth_state.stats["token_exchanges"] += 1
                    oauth_state.stats["pkce_verified"] += 1

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    },
                )

        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="mock-google-oauth", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None


if __name__ == "__main__":
    import argparse
    import time

    parser = argparse.ArgumentParser(description="Run local mock Google OAuth2 + PKCE server")
    parser.add_argument("--port", type=int, default=9101)
    parser.add_argument("--client-id", default="test-google-client-id")
    parser.add_argument("--client-secret", default="test-google-client-secret")
    args = parser.parse_args()

    srv = MockGoogleOAuthServer(
        port=args.port, client_id=args.client_id, client_secret=args.client_secret
    ).start()
    print(f"Mock Google OAuth2 server listening on {srv.base_url}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
