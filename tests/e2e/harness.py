"""
Shared E2E Test Harness for A Present For All.

Manages the real compiled Rust server lifecycle (including clean restarts against
the same DATA_DIR to verify plain-file persistence), local mock Google OAuth2
+ PKCE IdP, local mock boutique store server, and Chromium launch helpers.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, BrowserContext, Page, Playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "static"
PROOFS_DIR = REPO_ROOT / "proofs"
CHROMIUM_CANDIDATE = Path("/opt/ms-playwright/chromium-1255/chrome-linux64/chrome")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def ensure_rust_binary() -> Path:
    """Return path to the newest compiled Rust server binary, building if needed."""
    debug_bin = REPO_ROOT / "target" / "debug" / "apresentforall"
    release_bin = REPO_ROOT / "target" / "release" / "apresentforall"
    candidates = [
        b for b in (debug_bin, release_bin) if b.is_file() and os.access(b, os.X_OK)
    ]
    if candidates:
        return max(candidates, key=lambda p: p.stat().st_mtime)

    subprocess.run(
        ["cargo", "build"],
        cwd=str(REPO_ROOT),
        check=True,
    )
    assert debug_bin.is_file(), f"Expected compiled binary at {debug_bin}"
    return debug_bin


def launch_chromium(playwright: Playwright, headless: bool = True) -> Browser:
    launch_kwargs: dict[str, Any] = {
        "headless": headless,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--font-render-hinting=none",
        ],
    }
    if CHROMIUM_CANDIDATE.is_file() and os.access(CHROMIUM_CANDIDATE, os.X_OK):
        launch_kwargs["executable_path"] = str(CHROMIUM_CANDIDATE)
    return playwright.chromium.launch(**launch_kwargs)


class RustAppServer:
    """Manages the real compiled `apresentforall` Rust HTTP server process."""

    def __init__(
        self,
        data_dir: Path,
        oauth_auth_url: str,
        oauth_token_url: str,
        oauth_userinfo_url: str,
        client_id: str = "test-google-client-id",
        client_secret: str = "test-google-client-secret",
        port: int | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.binary = ensure_rust_binary()
        self.data_dir = Path(data_dir)
        self.port = port or find_free_port()
        self.host = "127.0.0.1"
        self.oauth_auth_url = oauth_auth_url
        self.oauth_token_url = oauth_token_url
        self.oauth_userinfo_url = oauth_userinfo_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.extra_env = dict(extra_env) if extra_env else {}
        self.proc: subprocess.Popen[bytes] | None = None
        self.log_path = self.data_dir / "rust-server.log"

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "RustAppServer":
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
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
                "RUST_LOG": "apresentforall=info,tower_http=info",
            }
        )
        if self.extra_env:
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

    def _wait_for_health(self, timeout_s: float = 15.0) -> None:
        deadline = time.monotonic() + timeout_s
        health_url = f"{self.base_url}/api/health"
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if self.proc and self.proc.poll() is not None:
                logs = self.log_path.read_text(errors="replace") if self.log_path.exists() else ""
                raise RuntimeError(
                    f"Rust server exited early with code {self.proc.returncode}:\n{logs}"
                )
            try:
                with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                    if resp.status == 200:
                        return
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = exc
            time.sleep(0.1)
        raise TimeoutError(f"Rust server failed to become healthy at {health_url}: {last_err}")

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
            self.proc = None
        if hasattr(self, "_log_file") and self._log_file:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def restart(self) -> None:
        """Hard stop and start a brand-new Rust server process on the same DATA_DIR & port."""
        self.stop()
        time.sleep(0.25)
        self.start()


class PageErrorTracker:
    """Collects console errors, uncaught page errors, and failed network responses."""

    def __init__(self, page: Page, label: str = "page") -> None:
        self.label = label
        self.console_errors: list[str] = []
        self.page_errors: list[str] = []
        self.failed_assets: list[str] = []

        def on_console(msg: Any) -> None:
            if msg.type == "error":
                # Ignore expected 401 from initial /api/me check when unauthenticated
                text = msg.text
                if "401" in text and "/api/me" in text:
                    return
                if "status of 401" in text:
                    return
                # Ignore external Google Fonts failure if offline/sandboxed
                if "fonts.googleapis.com" in text or "fonts.gstatic.com" in text:
                    return
                self.console_errors.append(f"[{label}] console.error: {text}")

        def on_pageerror(err: Any) -> None:
            self.page_errors.append(f"[{label}] pageerror: {err}")

        def on_response(resp: Any) -> None:
            url = resp.url
            if "fonts.googleapis.com" in url or "fonts.gstatic.com" in url:
                return
            if resp.status >= 400:
                # Expected 401 on /api/me while logged out, or intentional 409/403 API tests
                if resp.status == 401 and url.endswith("/api/me"):
                    return
                if resp.request.resource_type in ("image", "stylesheet", "script", "document"):
                    self.failed_assets.append(f"[{label}] {resp.status} {url}")

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("response", on_response)

    def assert_clean(self) -> None:
        problems = self.console_errors + self.page_errors + self.failed_assets
        assert not problems, "Browser errors detected:\n" + "\n".join(problems)


def assert_no_horizontal_overflow(page: Page, context_name: str = "") -> None:
    metrics = page.evaluate(
        """() => ({
            scrollWidth: document.documentElement.scrollWidth,
            clientWidth: document.documentElement.clientWidth,
            bodyScrollWidth: document.body.scrollWidth,
        })"""
    )
    assert metrics["scrollWidth"] <= metrics["clientWidth"] + 1, (
        f"Horizontal overflow in {context_name}: {metrics}"
    )


def assert_all_visible_images_loaded(page: Page, context_name: str = "") -> None:
    # Trigger loading for any below-the-fold loading="lazy" images, then restore scroll
    page.evaluate(
        """() => {
            const imgs = Array.from(document.querySelectorAll('img[loading="lazy"]'));
            for (const img of imgs) {
                const style = window.getComputedStyle(img);
                const rect = img.getBoundingClientRect();
                if (!img.hidden && style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0 && !img.complete) {
                    img.loading = 'eager';
                }
            }
        }"""
    )
    page.wait_for_function(
        """() => {
            const imgs = Array.from(document.querySelectorAll('img'));
            return imgs
                .filter(img => {
                    const style = window.getComputedStyle(img);
                    const rect = img.getBoundingClientRect();
                    return !img.hidden && style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
                })
                .every(img => img.complete && img.naturalWidth > 0);
        }""",
        timeout=5000,
    )
    broken = page.evaluate(
        """() => {
            const imgs = Array.from(document.querySelectorAll('img'));
            return imgs
                .filter(img => {
                    const style = window.getComputedStyle(img);
                    const rect = img.getBoundingClientRect();
                    return !img.hidden && style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
                })
                .filter(img => !img.complete || img.naturalWidth === 0)
                .map(img => ({ src: img.src, alt: img.alt }));
        }"""
    )
    assert not broken, f"Broken visible images in {context_name}: {broken}"


def sign_in_via_google_oauth(
    page: Page,
    base_url: str,
    user_key: str,
    expected_name: str,
    pause_ms: int = 0,
) -> None:
    """Drive the full Google OAuth2 Authorization Code + PKCE redirect flow."""
    page.goto(base_url, wait_until="domcontentloaded")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    if pause_ms:
        page.wait_for_timeout(pause_ms)

    page.click("#btn-google-signin")
    page.wait_for_selector(f'[data-testid="oauth-user-{user_key}"]', state="visible", timeout=10000)
    if pause_ms:
        page.wait_for_timeout(pause_ms)

    page.click(f'[data-testid="oauth-user-{user_key}"]')
    page.wait_for_selector("#app-view", state="visible", timeout=10000)
    page.wait_for_function(
        """(expected) => {
            const el = document.getElementById('user-profile-name');
            return el && el.textContent && el.textContent.trim() === expected;
        }""",
        arg=expected_name,
        timeout=10000,
    )
    if pause_ms:
        page.wait_for_timeout(pause_ms)


def create_context(
    browser: Browser,
    viewport: dict[str, int] | None = None,
    record_video_dir: Path | None = None,
) -> BrowserContext:
    vp = viewport or {"width": 1440, "height": 900}
    kwargs: dict[str, Any] = {
        "viewport": vp,
        "device_scale_factor": 1,
    }
    if record_video_dir is not None:
        record_video_dir.mkdir(parents=True, exist_ok=True)
        kwargs["record_video_dir"] = str(record_video_dir)
        kwargs["record_video_size"] = vp
    return browser.new_context(**kwargs)


def take_clean_screenshot(
    page: Page,
    path: Path,
    *,
    full_page: bool = True,
    clear_toasts: bool = True,
    scroll_top: bool = True,
    settle_ms: int = 150,
) -> None:
    """Capture a clean static UI screenshot free of sticky-header slicing and transient toasts."""
    page.evaluate(
        """([doScroll, doClear]) => {
            if (doScroll) {
                window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
            }
            if (doClear) {
                const tc = document.getElementById('toast-container');
                if (tc) tc.replaceChildren();
            }
        }""",
        [scroll_top, clear_toasts],
    )
    if settle_ms > 0:
        page.wait_for_timeout(settle_ms)
    page.screenshot(path=str(path), full_page=full_page)


def dismiss_cookie_banner(page: Page, *, accept: bool = False, timeout_ms: int = 2500) -> bool:
    """Dismiss the GDPR/ePrivacy cookie consent banner if visible."""
    btn_sel = "#btn-cookie-accept" if accept else "#btn-cookie-reject"
    banner = page.locator("#cookie-banner")
    try:
        banner.wait_for(state="visible", timeout=timeout_ms)
    except Exception:
        return False
    page.click(btn_sel)
    banner.wait_for(state="hidden", timeout=5000)
    return True


