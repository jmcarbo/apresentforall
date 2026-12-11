"""
Comprehensive PR #8 Playwright E2E Test Suite:
6-Locale i18n + Native Arabic RTL, Multi-Country Regulatory Compliance,
and WCAG 2.2 AA / EAA Accessibility on latest main (covering PR #5/#6/#7 UI).

Tests ALL 12 scenarios against the REAL compiled Rust server, local Mock Google OAuth2
+ PKCE IdP, local Mock Boutique Store, and local Mock Resend REST API server:
  1.  Zero External CDN / Third-Party Requests Pre-Consent + Security Headers + 0 localStorage
  2.  CNIL / EDPB Equal-Prominence Cookie Banner + 180-Day TTL + Revocation Cleanup
  3.  Global Privacy Control (Sec-GPC: 1 & navigator.globalPrivacyControl = true) + Vary: Sec-GPC
  4.  Pre-Consent Cross-Origin External Media Gating (.external-media-gate -> Load External Images)
  5.  6-Locale i18n (en, es, ca, fr, de, ar) + 791x6 Parity + Native Arabic dir="rtl" Across PR #5/#6/#7 UI
  6.  COPPA / GDPR Art. 8 Minor Data Minimization (UI + Direct API 400 + Minor Privacy Protected Badge)
  7.  Localized Legal Disclosures Center (Impressum + Live Resend Sub-Processor + EAA Statement + ?locale=)
  8.  GDPR Art. 15/20 DSAR Portable JSON Export (Strict Art. 15(4) Surprise Shield Even When Admin Unhid Bought Presents!)
  9.  GDPR Art. 17 Right to Erasure Across All 8 Plain-File Collections + Admin-Priority Creator Transfer + Empty Circle GC
  10. WCAG 2.2 AA / EAA Accessibility Suite (Alt+A, Focus Trap, Escape Restore, 21:1 AAA High Contrast,
      130% Text Scale, Reduced Motion, Reading Spacing, Live Announcer)
  11. Responsive (1440x900 & 390x844) + Fitts's Law (>= 44px) + Zero Console/Page Errors
  12. Plain-File Persistence (data/consents/*.json & 180-day TTL) Across Hard Rust Server Restart

Run directly:
  python3 tests/e2e/test_pr8_compliance_i18n_a11y.py
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    REPO_ROOT,
    STATIC_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_resend_server import MAIL_ENV_KEYS_TO_SCRUB, MockResendServer
from mock_store_server import MockStoreServer

CSRF_HEADERS = {"X-Requested-With": "fetch"}
FORBIDDEN_BLIND_KEYS = {
    "claimed_by",
    "claimed_by_id",
    "claimed_by_name",
    "claimed_by_me",
    "is_claimed",
    "purchased",
    "claimed_at",
}

RAW_I18N_KEY_RE = re.compile(
    r"\b(?:mail|admin|delete_group|privacy_center|legal|a11y|cookie|people|tabs|modal|shield|media_gate|status)\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\b"
)
ARABIC_SCRIPT_RE = re.compile(r"[\u0600-\u06FF]")

LEGAL_ENV_KEYS_TO_SCRUB = (
    "LEGAL_OPERATOR_NAME",
    "LEGAL_OPERATOR_ADDRESS",
    "LEGAL_CONTACT_EMAIL",
    "LEGAL_DPO_EMAIL",
    "LEGAL_REGISTER_INFO",
    "LEGAL_VAT_ID",
    "LEGAL_JURISDICTION",
    "LEGAL_PRIVACY_POLICY_VERSION",
    "FLY_REGION",
    "PRIMARY_REGION",
)


class ComplianceRustAppServer(RustAppServer):
    """Hermetic RustAppServer configured with Resend + Legal Impressum environment variables."""

    def __init__(
        self,
        *,
        data_dir: Path,
        oauth_auth_url: str,
        oauth_token_url: str,
        oauth_userinfo_url: str,
        extra_env: dict[str, str] | None = None,
        port: int | None = None,
    ) -> None:
        super().__init__(
            data_dir=data_dir,
            oauth_auth_url=oauth_auth_url,
            oauth_token_url=oauth_token_url,
            oauth_userinfo_url=oauth_userinfo_url,
            port=port,
        )
        self.extra_env = dict(extra_env or {})

    def start(self) -> "ComplianceRustAppServer":
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for key in (*MAIL_ENV_KEYS_TO_SCRUB, *LEGAL_ENV_KEYS_TO_SCRUB):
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


def find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path}.{k}"
            if k in FORBIDDEN_BLIND_KEYS:
                hits.append(cur)
            hits.extend(find_forbidden_keys(v, cur))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(find_forbidden_keys(item, f"{path}[{i}]"))
    return hits


def _parse_rgba(color_str: str) -> tuple[float, float, float, float]:
    s = color_str.strip().lower()
    if s == "transparent":
        return (0.0, 0.0, 0.0, 0.0)
    if s.startswith("rgba(") and s.endswith(")"):
        parts = [p.strip() for p in s[5:-1].split(",")]
        return (float(parts[0]), float(parts[1]), float(parts[2]), float(parts[3]))
    if s.startswith("rgb(") and s.endswith(")"):
        parts = [p.strip() for p in s[4:-1].split(",")]
        return (float(parts[0]), float(parts[1]), float(parts[2]), 1.0)
    return (0.0, 0.0, 0.0, 1.0)


def _composite_over(
    fg: tuple[float, float, float, float], bg: tuple[float, float, float]
) -> tuple[float, float, float]:
    a = fg[3]
    return (
        fg[0] * a + bg[0] * (1.0 - a),
        fg[1] * a + bg[1] * (1.0 - a),
        fg[2] * a + bg[2] * (1.0 - a),
    )


def _rel_luminance(rgb: tuple[float, float, float]) -> float:
    def ch(c: float) -> float:
        v = c / 255.0
        return v / 12.92 if v <= 0.03928 else math.pow((v + 0.055) / 1.055, 2.4)

    return 0.2126 * ch(rgb[0]) + 0.7152 * ch(rgb[1]) + 0.0722 * ch(rgb[2])


def contrast_ratio(fg_rgb: tuple[float, float, float], bg_rgb: tuple[float, float, float]) -> float:
    l1 = _rel_luminance(fg_rgb)
    l2 = _rel_luminance(bg_rgb)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return round((hi + 0.05) / (lo + 0.05), 2)


def measure_contrast(
    page: Page,
    selector: str,
    default_bg: tuple[float, float, float] = (255.0, 255.0, 255.0),
) -> dict[str, Any]:
    raw = page.evaluate(
        """(sel) => {
            const el = document.querySelector(sel);
            if (!el) return null;
            const cs = window.getComputedStyle(el);
            const bgLayers = [];
            let cur = el;
            while (cur && cur.nodeType === 1) {
                const bg = window.getComputedStyle(cur).backgroundColor;
                if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') {
                    bgLayers.push(bg);
                }
                cur = cur.parentElement;
            }
            return {
                text: (el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 64),
                color: cs.color,
                bgLayers,
                fontSize: parseFloat(cs.fontSize),
                fontWeight: cs.fontWeight,
            };
        }""",
        selector,
    )
    assert raw is not None, f"Selector not found for contrast check: {selector}"
    eff_bg = default_bg
    for layer_str in reversed(raw["bgLayers"]):
        eff_bg = _composite_over(_parse_rgba(layer_str), eff_bg)
    eff_fg = _composite_over(_parse_rgba(raw["color"]), eff_bg)
    ratio = contrast_ratio(eff_fg, eff_bg)
    return {
        "selector": selector,
        "text": raw["text"],
        "ratio": ratio,
        "font_size_px": round(raw["fontSize"], 1),
    }


def check_locale_dictionary_parity() -> dict[str, Any]:
    """Run Node ES module check verifying all 6 locales have 100% identical key sets."""
    script = """
import en from './static/js/i18n/locales/en.js';
const enKeys = Object.keys(en);
const report = { en: { count: enKeys.length, missing: 0, extra: 0 } };
for (const code of ['es', 'ca', 'fr', 'de', 'ar']) {
  const mod = await import(`./static/js/i18n/locales/${code}.js`);
  const dict = mod.default;
  const keys = Object.keys(dict);
  const missing = enKeys.filter((k) => !(k in dict));
  const extra = keys.filter((k) => !(k in en));
  report[code] = { count: keys.length, missing: missing.length, extra: extra.length };
}
console.log(JSON.stringify(report));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    report = json.loads(proc.stdout.strip())
    base_count = report["en"]["count"]
    assert base_count >= 700, f"Expected >= 700 translation keys, got {base_count}"
    for code, stats in report.items():
        assert stats["count"] == base_count and stats["missing"] == 0 and stats["extra"] == 0, (
            f"Locale parity failure for {code}: {stats}"
        )
    return report


def assert_authentic_arabic(text: str, surface_name: str) -> None:
    assert ARABIC_SCRIPT_RE.search(text), (
        f"Expected authentic Arabic script in {surface_name}, got: {text[:240]!r}"
    )
    raw_keys = RAW_I18N_KEY_RE.findall(text)
    assert not raw_keys, (
        f"Untranslated raw i18n keys detected in {surface_name}: {raw_keys}"
    )


def run_pr8_compliance_suite() -> dict[str, Any]:
    results: dict[str, Any] = {"checks": [], "metrics": {}}

    def record_pass(name: str, detail: str = "") -> None:
        results["checks"].append({"name": name, "status": "PASS", "detail": detail})
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""), flush=True)

    legal_env = {
        "LEGAL_OPERATOR_NAME": "A Present For All Demo GmbH",
        "LEGAL_OPERATOR_ADDRESS": "Lindenstrasse 42, 10115 Berlin, Germany",
        "LEGAL_CONTACT_EMAIL": "privacy@apresentforall.example",
        "LEGAL_DPO_EMAIL": "dpo@apresentforall.example",
        "LEGAL_REGISTER_INFO": "Amtsgericht Charlottenburg HRB 98765",
        "LEGAL_VAT_ID": "DE298765432",
        "LEGAL_JURISDICTION": "EU/EEA (GDPR, ePrivacy, DDG, LSSI-CE, LCEN, EAA) & US (CCPA/CPRA, COPPA)",
        "LEGAL_PRIVACY_POLICY_VERSION": "2026-12-10",
        "FLY_REGION": "fra",
    }

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    resend_server = MockResendServer(expected_api_key="re_test_pr8_compliance_key").start()
    tmp_dir = tempfile.TemporaryDirectory(prefix="apresentforall-pr8-e2e-")
    data_dir = Path(tmp_dir.name)

    mail_env = {
        "MAIL_PROVIDER": "resend",
        "RESEND_API_KEY": resend_server.expected_api_key,
        "RESEND_API_BASE_URL": resend_server.base_url,
        "MAIL_FROM": "A Present For All <gifts@apresentforall.example>",
        "MAIL_REPLY_TO": "support@apresentforall.example",
        "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
    }

    rust_server = ComplianceRustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
        extra_env={**legal_env, **mail_env},
    ).start()

    app_origin = urlparse(rust_server.base_url).netloc
    store_origin = urlparse(store_server.base_url).netloc

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # ==================================================================
            # SCENARIO 1: Zero External CDN / Third-Party Requests Pre-Consent
            #             + Security Headers + localStorage.length === 0
            # ==================================================================
            ctx_anon = create_context(browser, {"width": 1440, "height": 900})
            page_anon = ctx_anon.new_page()
            err_anon = PageErrorTracker(page_anon, "anon-pr8")

            third_party_initial: list[str] = []
            same_origin_initial: list[str] = []

            def track_initial_request(req: Any) -> None:
                parsed = urlparse(req.url)
                if parsed.scheme in ("http", "https"):
                    if parsed.netloc != app_origin:
                        third_party_initial.append(req.url)
                    else:
                        same_origin_initial.append(req.url)

            page_anon.on("request", track_initial_request)
            resp_home = page_anon.goto(rust_server.base_url, wait_until="networkidle")
            assert resp_home is not None and resp_home.status == 200
            page_anon.wait_for_selector("#auth-view", state="visible", timeout=10000)
            page_anon.remove_listener("request", track_initial_request)

            assert len(third_party_initial) == 0, (
                f"DSGVO VIOLATION: Third-party requests fired before consent: {third_party_initial}"
            )

            hdrs = {k.lower(): v for k, v in resp_home.headers.items()}
            csp = hdrs.get("content-security-policy", "")
            perm_policy = hdrs.get("permissions-policy", "")
            ref_policy = hdrs.get("referrer-policy", "")
            xcto = hdrs.get("x-content-type-options", "")
            xfo = hdrs.get("x-frame-options", "")

            assert "fonts.googleapis.com" not in csp and "fonts.gstatic.com" not in csp, (
                f"CSP must not allow Google Fonts CDNs: {csp!r}"
            )
            assert "font-src 'self' data:" in csp and "frame-ancestors 'none'" in csp, (
                f"CSP missing strict font-src/frame-ancestors: {csp!r}"
            )
            assert "camera=()" in perm_policy and "microphone=()" in perm_policy and "geolocation=()" in perm_policy, (
                f"Incomplete Permissions-Policy: {perm_policy!r}"
            )
            assert ref_policy in ("no-referrer", "strict-origin-when-cross-origin"), (
                f"Unexpected Referrer-Policy: {ref_policy!r}"
            )
            assert xcto.lower() == "nosniff", f"Unexpected X-Content-Type-Options: {xcto!r}"
            assert xfo.upper() == "DENY", f"Unexpected X-Frame-Options: {xfo!r}"

            ls_len_initial = page_anon.evaluate("() => window.localStorage.length")
            assert ls_len_initial == 0, f"Expected localStorage.length === 0 pre-consent, got {ls_len_initial}"

            results["metrics"]["security_headers"] = {
                "third_party_requests_pre_consent": 0,
                "same_origin_assets": len(same_origin_initial),
                "permissions_policy": perm_policy,
                "referrer_policy": ref_policy,
                "x_content_type_options": xcto,
                "x_frame_options": xfo,
                "csp_zero_google_fonts": True,
                "localStorage_pre_consent": ls_len_initial,
            }
            record_pass(
                "1. Zero External CDN / Third-Party Requests Pre-Consent + Security Headers",
                f"0 third-party requests ({len(same_origin_initial)} same-origin), Permissions-Policy, Referrer-Policy='{ref_policy}', nosniff, DENY, strict font-free CSP, localStorage=0",
            )

            # ==================================================================
            # SCENARIO 2: CNIL / EDPB Equal-Prominence Cookie Banner + 180d TTL + Revocation
            # ==================================================================
            page_anon.wait_for_selector("#cookie-banner", state="visible", timeout=10000)
            reject_box = page_anon.locator("#btn-cookie-reject").bounding_box()
            customize_box = page_anon.locator("#btn-cookie-customize").bounding_box()
            accept_box = page_anon.locator("#btn-cookie-accept").bounding_box()
            assert reject_box and customize_box and accept_box
            for name, box in (("reject", reject_box), ("customize", customize_box), ("accept", accept_box)):
                assert box["height"] >= 44.0, f"Cookie banner button {name} height < 44px: {box}"

            heights = [reject_box["height"], customize_box["height"], accept_box["height"]]
            assert max(heights) - min(heights) <= 4.0, f"Cookie banner CTA heights uneven: {heights}"

            cta_styles = page_anon.evaluate(
                """() => {
                    const pick = (id) => {
                        const cs = getComputedStyle(document.getElementById(id));
                        return { bg: cs.backgroundColor, color: cs.color, fw: cs.fontWeight, fs: cs.fontSize };
                    };
                    return {
                        reject: pick('btn-cookie-reject'),
                        customize: pick('btn-cookie-customize'),
                        accept: pick('btn-cookie-accept'),
                    };
                }"""
            )
            assert cta_styles["reject"] == cta_styles["accept"] == cta_styles["customize"], (
                f"CNIL/EDPB equal-prominence violation across banner CTAs: {cta_styles}"
            )

            banner_contrasts = {
                "reject": measure_contrast(page_anon, "#btn-cookie-reject"),
                "customize": measure_contrast(page_anon, "#btn-cookie-customize"),
                "accept": measure_contrast(page_anon, "#btn-cookie-accept"),
            }
            for k, m in banner_contrasts.items():
                assert m["ratio"] >= 4.5, f"Cookie CTA {k} failed WCAG AA contrast: {m}"

            # Click Reject Non-Essential
            with page_anon.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.request.method == "PUT" and r.status == 200,
                timeout=10000,
            ):
                page_anon.click("#btn-cookie-reject")
            page_anon.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

            consent_after_reject = page_anon.evaluate(
                """async () => (await fetch('/api/compliance/consent')).json()"""
            )["consent"]
            assert consent_after_reject["has_choice"] is True
            assert consent_after_reject["preferences"] is False
            assert consent_after_reject["external_media"] is False
            assert consent_after_reject["ttl_days"] == 180
            assert page_anon.evaluate("() => window.localStorage.length") == 0

            # Reload -> banner stays hidden
            page_anon.reload(wait_until="networkidle")
            page_anon.wait_for_selector("#auth-view", state="visible", timeout=10000)
            assert page_anon.locator("#cookie-banner").is_hidden()

            # Open #modal-cookie-prefs, enable preferences + external_media, save -> 180d TTL + localStorage populated
            page_anon.click("#btn-footer-cookies-auth")
            page_anon.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=10000)
            page_anon.check("#toggle-consent-preferences")
            page_anon.check("#toggle-consent-external-media")
            with page_anon.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.request.method == "PUT" and r.status == 200,
                timeout=10000,
            ):
                page_anon.click("#btn-cookie-prefs-save")
            page_anon.wait_for_selector("#modal-cookie-prefs[open]", state="hidden", timeout=10000)

            consent_optin = page_anon.evaluate(
                """async () => (await fetch('/api/compliance/consent')).json()"""
            )["consent"]
            assert consent_optin["has_choice"] is True
            assert consent_optin["preferences"] is True
            assert consent_optin["external_media"] is True
            assert consent_optin["ttl_days"] == 180
            assert consent_optin["updated_at"] and consent_optin["expires_at"]
            dt_upd = datetime.fromisoformat(consent_optin["updated_at"].replace("Z", "+00:00"))
            dt_exp = datetime.fromisoformat(consent_optin["expires_at"].replace("Z", "+00:00"))
            ttl_delta_days = round((dt_exp - dt_upd).total_seconds() / 86400.0, 2)
            assert 179.9 <= ttl_delta_days <= 180.1, f"Expected 180-day TTL, got {ttl_delta_days}"

            ls_keys_optin = page_anon.evaluate("() => Object.keys(window.localStorage)")
            assert len(ls_keys_optin) >= 2 and all(k.startswith("apfa_") for k in ls_keys_optin), (
                f"Expected apfa_* keys in localStorage after opt-in, got {ls_keys_optin}"
            )

            # Revoke preferences -> localStorage cleared IMMEDIATELY!
            page_anon.click("#btn-footer-cookies-auth")
            page_anon.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=10000)
            page_anon.uncheck("#toggle-consent-preferences")
            with page_anon.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.request.method == "PUT" and r.status == 200,
                timeout=10000,
            ):
                page_anon.click("#btn-cookie-prefs-save")
            page_anon.wait_for_selector("#modal-cookie-prefs[open]", state="hidden", timeout=10000)
            ls_keys_revoked = page_anon.evaluate("() => Object.keys(window.localStorage)")
            assert ls_keys_revoked == [], f"Expected localStorage cleared on revocation, got {ls_keys_revoked}"

            err_anon.assert_clean()
            ctx_anon.close()

            results["metrics"]["cookie_banner"] = {
                "reject_height": round(reject_box["height"], 1),
                "customize_height": round(customize_box["height"], 1),
                "accept_height": round(accept_box["height"], 1),
                "equal_prominence_verified": True,
                "contrasts": {k: v["ratio"] for k, v in banner_contrasts.items()},
                "ttl_days": 180,
                "revocation_cleared_localStorage": True,
            }
            record_pass(
                "2. CNIL / EDPB Equal-Prominence Cookie Banner + 180-Day TTL + Revocation",
                f"All 3 CTAs={reject_box['height']:.0f}px identical styles (contrast {banner_contrasts['reject']['ratio']}:1), Reject->0 localStorage, Opt-in->180d TTL & apfa_* stored, Revoke->cleared",
            )

            # ==================================================================
            # SCENARIO 3: Global Privacy Control (Sec-GPC: 1 & navigator.globalPrivacyControl)
            # ==================================================================
            ctx_gpc = browser.new_context(
                viewport={"width": 1440, "height": 900},
                extra_http_headers={"Sec-GPC": "1"},
            )
            ctx_gpc.add_init_script(
                "Object.defineProperty(navigator, 'globalPrivacyControl', { get: () => true });"
            )
            page_gpc = ctx_gpc.new_page()
            err_gpc = PageErrorTracker(page_gpc, "gpc-pr8")
            page_gpc.goto(rust_server.base_url, wait_until="networkidle")
            page_gpc.wait_for_selector("#auth-view", state="visible", timeout=10000)

            assert page_gpc.locator("#cookie-banner").is_hidden(), (
                "CCPA/CPRA violation: #cookie-banner must be auto-suppressed when Sec-GPC: 1 is active!"
            )
            assert page_gpc.locator("#gpc-badge-auth").is_visible(), (
                "Expected #gpc-badge-auth ('GPC Active') visible when GPC is active"
            )
            assert "GPC Active" in page_gpc.locator("#gpc-badge-auth").inner_text()

            gpc_get = page_gpc.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/consent');
                    return {
                        status: r.status,
                        vary: r.headers.get('vary') || '',
                        body: await r.json(),
                    };
                }"""
            )
            assert gpc_get["status"] == 200
            assert "sec-gpc" in gpc_get["vary"].lower(), f"Missing Vary: Sec-GPC header: {gpc_get['vary']!r}"
            gc = gpc_get["body"]["consent"]
            assert gc["gpc_signal_detected"] is True
            assert gc["gpc_applied"] is True
            assert gc["preferences"] is False
            assert gc["external_media"] is False

            # Server unconditionally overrides PUT {preferences: true, external_media: true} under Sec-GPC: 1
            gpc_put = page_gpc.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/consent', {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
                        body: JSON.stringify({ preferences: true, external_media: true, locale: 'en' })
                    });
                    return { status: r.status, vary: r.headers.get('vary') || '', body: await r.json() };
                }"""
            )
            assert gpc_put["status"] == 200
            assert "sec-gpc" in gpc_put["vary"].lower()
            assert gpc_put["body"]["consent"]["preferences"] is False
            assert gpc_put["body"]["consent"]["external_media"] is False
            assert gpc_put["body"]["consent"]["gpc_applied"] is True

            # Cookie Preferences modal shows GPC notice & locks optional toggles OFF
            page_gpc.click("#btn-footer-cookies-auth")
            page_gpc.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=10000)
            assert page_gpc.locator("#cookie-prefs-gpc-notice").is_visible()
            assert page_gpc.locator("#toggle-consent-preferences").is_disabled()
            assert not page_gpc.locator("#toggle-consent-preferences").is_checked()
            assert page_gpc.locator("#toggle-consent-external-media").is_disabled()
            assert not page_gpc.locator("#toggle-consent-external-media").is_checked()
            page_gpc.keyboard.press("Escape")
            page_gpc.wait_for_selector("#modal-cookie-prefs[open]", state="hidden", timeout=5000)

            # Verify live GPC unlock (no permanent lockout!): without Sec-GPC: 1 header,
            # a user who previously had a GPC record can now explicitly opt in!
            ctx_unlock = browser.new_context(viewport={"width": 1440, "height": 900})
            page_unlock = ctx_unlock.new_page()
            err_unlock = PageErrorTracker(page_unlock, "gpc-unlock-pr8")
            page_unlock.goto(rust_server.base_url, wait_until="networkidle")
            unlock_put = page_unlock.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/consent', {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
                        body: JSON.stringify({ preferences: true, external_media: true, locale: 'en' })
                    });
                    return { status: r.status, body: await r.json() };
                }"""
            )
            assert unlock_put["status"] == 200
            assert unlock_put["body"]["consent"]["gpc_signal_detected"] is False
            assert unlock_put["body"]["consent"]["gpc_applied"] is False
            assert unlock_put["body"]["consent"]["preferences"] is True
            assert unlock_put["body"]["consent"]["external_media"] is True
            err_unlock.assert_clean()
            ctx_unlock.close()

            err_gpc.assert_clean()
            ctx_gpc.close()
            results["metrics"]["gpc"] = {
                "banner_auto_suppressed": True,
                "badge_visible": True,
                "vary_header": gpc_get["vary"],
                "server_override_enforced": True,
                "live_gpc_unlock_verified": True,
            }
            record_pass(
                "3. Global Privacy Control (Sec-GPC: 1 & navigator.globalPrivacyControl)",
                f"#cookie-banner suppressed, 'GPC Active' visible, Vary='{gpc_get['vary']}', preferences=false & external_media=false enforced, live unlock when GPC disabled verified",
            )

            # ==================================================================
            # SCENARIO 4: Pre-Consent Cross-Origin External Media Gating
            # ==================================================================
            ctx_alice = create_context(browser, {"width": 1440, "height": 900})
            page_alice = ctx_alice.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-pr8")

            sign_in_via_google_oauth(page_alice, rust_server.base_url, "alice", "Alice Rivera")
            alice_me = page_alice.evaluate("""async () => (await fetch('/api/me')).json()""")
            alice_id = (alice_me.get("user") or alice_me)["id"]

            # Reject cookies first so external_media is explicitly false
            if page_alice.locator("#cookie-banner").is_visible():
                with page_alice.expect_response(
                    lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                    timeout=10000,
                ):
                    page_alice.click("#btn-cookie-reject")
                page_alice.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

            # Create main circle "Compliance Holiday Circle"
            page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_alice.click("#btn-empty-create-group")
            page_alice.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
            page_alice.fill("#input-group-name", "Compliance Holiday Circle")
            page_alice.select_option("#select-group-currency", "EUR")
            page_alice.fill("#input-group-desc", "PR #8 i18n, Compliance & Accessibility verification circle")
            page_alice.click("#btn-submit-group")
            page_alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            invite_code = page_alice.locator("#group-invite-code").inner_text().strip()
            group_id = page_alice.locator("#group-select").input_value()

            # Track cross-origin requests to MockStoreServer while external_media is OFF
            store_requests_pre_consent: list[str] = []

            def track_store_req(req: Any) -> None:
                if urlparse(req.url).netloc == store_origin:
                    store_requests_pre_consent.append(req.url)

            page_alice.on("request", track_store_req)

            page_alice.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
            page_alice.click("#btn-fetch-url")
            page_alice.wait_for_function(
                """() => document.getElementById('input-present-name')?.value?.trim() === 'Handcrafted Ceramic Pour-Over Coffee Set'""",
                timeout=10000,
            )
            # Composer preview must show .external-media-gate, NOT an <img>
            assert page_alice.locator("#preview-present-image-box .external-media-gate").is_visible()
            assert page_alice.locator("#preview-present-image-box img").count() == 0

            page_alice.click("#btn-add-present")
            pour_over_card = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")'
            )
            pour_over_card.wait_for(state="visible", timeout=10000)
            page_alice.wait_for_timeout(300)

            assert len(store_requests_pre_consent) == 0, (
                f"Pre-consent cross-origin image leak detected: {store_requests_pre_consent}"
            )
            assert pour_over_card.locator(".external-media-gate").is_visible()
            load_btn = pour_over_card.locator('[data-action="enable-external-media"]')
            assert load_btn.is_visible()
            assert "Load external images" in load_btn.inner_text()
            assert pour_over_card.locator("img").count() == 0
            page_alice.remove_listener("request", track_store_req)

            # Click "Load external images" -> updates consent external_media=true & renders product <img>!
            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.request.method == "PUT" and r.status == 200,
                timeout=10000,
            ) as media_consent_resp:
                load_btn.click()
            assert media_consent_resp.value.json()["consent"]["external_media"] is True

            page_alice.wait_for_function(
                """() => {
                    const img = document.querySelector('#my-wishlist-grid .present-card img');
                    return img && img.complete && img.naturalWidth > 0;
                }""",
                timeout=10000,
            )
            assert pour_over_card.locator(".external-media-gate").count() == 0

            results["metrics"]["external_media_gating"] = {
                "pre_consent_store_requests": 0,
                "placeholder_visible_pre_consent": True,
                "post_consent_img_loaded": True,
            }
            record_pass(
                "4. Pre-Consent Cross-Origin External Media Gating",
                "0 mock-store image requests pre-consent, .external-media-gate + 'Load external images' shown; 1-click consent -> naturalWidth > 0",
            )

            # ==================================================================
            # SCENARIO 5: 6-Locale i18n (en, es, ca, fr, de, ar) + Native Arabic dir="rtl"
            #             Covering PR #5, #6, #7 UI
            # ==================================================================
            parity_report = check_locale_dictionary_parity()
            results["metrics"]["i18n_parity"] = parity_report
            key_count = parity_report["en"]["count"]

            expected_locales = [
                ("en", "ltr", "My Wishlist", "68.00"),
                ("es", "ltr", "Mi Lista", "68,00"),
                ("ca", "ltr", "La Meva Llista", "68,00"),
                ("fr", "ltr", "Ma Liste", "68,00"),
                ("de", "ltr", "Meine Liste", "68,00"),
                ("ar", "rtl", "قائمتي", "68"),
            ]
            locale_snapshots: dict[str, Any] = {}
            for code, expected_dir, expected_tab, expected_price_frag in expected_locales:
                page_alice.select_option("#lang-select-app", code)
                page_alice.wait_for_function(
                    """([c, d]) => document.documentElement.lang === c && document.documentElement.dir === d""",
                    arg=[code, expected_dir],
                    timeout=5000,
                )
                tab_label = page_alice.locator("#tab-my-wishlist .workspace-tab__label").inner_text().strip()
                assert expected_tab in tab_label, f"Locale {code}: expected {expected_tab!r} in {tab_label!r}"
                price_text = page_alice.locator("#my-wishlist-grid .price-badge").first.inner_text().strip()
                has_price = (expected_price_frag in price_text) or (
                    code == "ar" and ("٦٨" in price_text or "68" in price_text)
                )
                assert has_price, f"Locale {code}: unexpected currency {price_text!r}"
                assert_no_horizontal_overflow(page_alice, f"locale-{code}-desktop")
                locale_snapshots[code] = {
                    "dir": expected_dir,
                    "tab_label": tab_label,
                    "price": price_text,
                }

            # Now active in Arabic ('ar', dir='rtl')! Audit ALL PR #5/#6/#7 surfaces & modals!
            assert page_alice.evaluate("() => document.documentElement.dir") == "rtl"

            # (a) My Wishlist + PR #7 Admin Hide/Unhide Bought Presents banner & modal in Arabic
            wl_text_ar = page_alice.locator("#panel-my-wishlist").inner_text()
            assert_authentic_arabic(wl_text_ar, "ar-my-wishlist")
            assert_authentic_arabic(
                page_alice.locator("#surprise-shield-banner").inner_text(),
                "ar-pr7-surprise-shield-banner",
            )
            page_alice.click("#btn-toggle-admin-reveal")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=5000)
            assert_authentic_arabic(
                page_alice.locator("#modal-admin-reveal-confirm").inner_text(),
                "ar-pr7-admin-reveal-modal",
            )
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=5000)

            # (b) PR #6 Mail & Notifications modal in Arabic
            page_alice.click("#btn-mail-settings")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=5000)
            assert_authentic_arabic(
                page_alice.locator("#modal-mail-settings").inner_text(),
                "ar-pr6-mail-settings-modal",
            )
            assert_no_horizontal_overflow(page_alice, "ar-rtl-mail-modal-desktop")
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=5000)

            # (c) People & Families: Creator/Admin pills, Pending Members, Admin Shield Card, PR #5 Danger Zone & Delete Circle modal in Arabic
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=5000)
            assert_authentic_arabic(
                page_alice.locator("#panel-people-families").inner_text(),
                "ar-people-families-panel",
            )
            assert_authentic_arabic(
                page_alice.locator("#admin-shield-control-card").inner_text(),
                "ar-pr7-admin-shield-card",
            )
            assert_authentic_arabic(
                page_alice.locator("#danger-zone-section").inner_text(),
                "ar-pr5-danger-zone",
            )
            page_alice.locator("#danger-zone-action button").click()
            page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=5000)
            assert_authentic_arabic(
                page_alice.locator("#modal-delete-group").inner_text(),
                "ar-pr5-delete-group-modal",
            )
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=5000)

            # (d) Group Wishlists & Shopping/Budgets tabs in Arabic
            page_alice.click("#tab-others-wishlists")
            page_alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=5000)
            assert_authentic_arabic(page_alice.locator("#panel-others-wishlists").inner_text(), "ar-others-wishlists")

            page_alice.click("#tab-my-buying")
            page_alice.wait_for_selector("#panel-my-buying", state="visible", timeout=5000)
            assert_authentic_arabic(page_alice.locator("#panel-my-buying").inner_text(), "ar-my-buying")

            # (e) RTL-reversed WAI-ARIA ArrowLeft / ArrowRight workspace tab navigation!
            page_alice.click("#tab-my-wishlist")
            page_alice.locator("#tab-my-wishlist").focus()
            page_alice.keyboard.press("ArrowLeft")
            assert page_alice.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true", (
                "RTL Keyboard violation: ArrowLeft should advance from Tab 1 -> Tab 2 in Arabic RTL!"
            )
            page_alice.keyboard.press("ArrowLeft")
            assert page_alice.locator("#tab-my-buying").get_attribute("aria-selected") == "true"
            page_alice.keyboard.press("ArrowRight")
            assert page_alice.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true"
            page_alice.keyboard.press("Home")
            assert page_alice.locator("#tab-my-wishlist").get_attribute("aria-selected") == "true"

            # (f) Arabic RTL 0px horizontal overflow on Mobile 390x844 across all 4 tabs
            page_alice.set_viewport_size({"width": 390, "height": 844})
            page_alice.wait_for_timeout(150)
            for tab_id in ("#tab-my-wishlist", "#tab-others-wishlists", "#tab-my-buying", "#tab-people-families"):
                page_alice.click(tab_id)
                assert_no_horizontal_overflow(page_alice, f"ar-rtl-mobile-{tab_id}")

            # Restore Desktop 1440x900 & English
            page_alice.set_viewport_size({"width": 1440, "height": 900})
            page_alice.select_option("#lang-select-app", "en")
            page_alice.wait_for_function(
                "() => document.documentElement.lang === 'en' && document.documentElement.dir === 'ltr'"
            )
            results["metrics"]["locales"] = locale_snapshots
            record_pass(
                "5. 6-Locale i18n (en, es, ca, fr, de, ar) + Arabic RTL Covering PR #5/#6/#7 UI",
                f"{key_count}x6={key_count * 6} strings parity (0 missing), PR #5/#6/#7 modals verified in authentic Arabic, RTL ArrowLeft/ArrowRight & 0px overflow on Desktop 1440px + Mobile 390px",
            )

            # ==================================================================
            # SCENARIO 6: COPPA / GDPR Art. 8 Minor Data Minimization
            # ==================================================================
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)

            # Create subgroup "Rivera Family" & assign Alice to it
            page_alice.click("#btn-new-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
            page_alice.fill("#input-subgroup-name", "Rivera Family")
            page_alice.fill("#input-subgroup-desc", "Alice & Leo Rivera")
            page_alice.click("#btn-save-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)

            alice_person_row = page_alice.locator('#people-list .person-row:has-text("Alice Rivera")')
            alice_person_row.wait_for(state="visible", timeout=10000)
            alice_person_row.locator('select[data-action="assign-subgroup"]').select_option(label="Rivera Family")
            page_alice.wait_for_timeout(250)

            # Open #modal-managed-person and test minor toggle behavior
            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Leo Rivera")
            page_alice.fill("#input-person-email", "should-clear-for-minor@example.com")
            assert not page_alice.locator("#input-person-email").is_disabled()
            assert page_alice.locator("#field-person-parental-consent").is_hidden()

            page_alice.check("#input-person-is-minor")
            assert page_alice.locator("#input-person-email").is_disabled(), (
                "COPPA/GDPR Art. 8 violation: #input-person-email must be disabled when is_minor is checked"
            )
            assert page_alice.input_value("#input-person-email") == "", (
                "COPPA/GDPR Art. 8 violation: #input-person-email must be cleared when is_minor is checked"
            )
            assert page_alice.locator("#field-person-parental-consent").is_visible()

            page_alice.check("#input-person-parental-consent")
            page_alice.fill("#input-person-notes", "Age 7 · loves wooden trains")
            page_alice.select_option("#select-person-subgroup", label="Rivera Family")
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)

            leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
            leo_row.wait_for(state="visible", timeout=10000)
            assert "Minor · Privacy Protected" in leo_row.inner_text(), (
                f"Expected 'Minor · Privacy Protected' badge on Leo Rivera row: {leo_row.inner_text()!r}"
            )
            assert leo_row.locator('[data-action="email-invite-person"]').count() == 0, (
                "COPPA violation: minor row must NOT have an Email Invite button!"
            )

            # Direct API checks via ctx_alice.request (keeps browser console 0 errors)
            mp_url = f"{rust_server.base_url}/api/groups/{group_id}/managed-persons"
            r_no_consent = ctx_alice.request.post(
                mp_url,
                headers=CSRF_HEADERS,
                data={
                    "name": "Blocked Minor No Consent",
                    "email": None,
                    "notes": "",
                    "subgroup_id": None,
                    "is_minor": True,
                    "parental_consent_attested": False,
                },
            )
            r_with_email = ctx_alice.request.post(
                mp_url,
                headers=CSRF_HEADERS,
                data={
                    "name": "Blocked Minor With Email",
                    "email": "minor@example.com",
                    "notes": "",
                    "subgroup_id": None,
                    "is_minor": True,
                    "parental_consent_attested": True,
                },
            )
            assert r_no_consent.status == 400, f"Expected 400 without parental attestation, got {r_no_consent.status}"
            assert r_with_email.status == 400, f"Expected 400 with minor email, got {r_with_email.status}"

            record_pass(
                "6. COPPA / GDPR Art. 8 Minor Data Minimization",
                "is_minor clears & disables email + shows parental consent; API rejected missing attestation (400) & minor email (400); Leo Rivera shows 'Minor · Privacy Protected' with 0 Email Invite buttons",
            )

            # ==================================================================
            # SCENARIO 7: Localized Legal Disclosures Center
            #             (Impressum + Resend Sub-Processor + EAA Statement + ?locale=)
            # ==================================================================
            page_alice.locator('footer.app-footer [data-open-legal="privacy"]').click()
            page_alice.wait_for_selector("#modal-legal[open]", state="visible", timeout=10000)

            privacy_panel_text = page_alice.locator("#legal-panel-privacy").inner_text()
            assert "never sell or share" in privacy_panel_text.lower()
            assert page_alice.locator("#legal-operator-unconfigured-privacy").is_hidden()

            subproc_text = page_alice.locator("#legal-subprocessor-text").inner_text()
            assert "Resend" in subproc_text and "100" in subproc_text, (
                f"Expected Resend sub-processor & 100-entry retention in #legal-subprocessor-text: {subproc_text!r}"
            )
            cookie_table_text = page_alice.locator("#legal-cookie-tbody").inner_text()
            for cname in ("apfa_session", "apfa_oauth_state", "apfa_consent_id", "localStorage"):
                assert cname in cookie_table_text, f"Cookie table missing {cname}: {cookie_table_text!r}"

            # Tab 2: Terms
            page_alice.click("#legal-tab-terms")
            page_alice.wait_for_selector("#legal-panel-terms", state="visible", timeout=5000)
            assert "coppa" in page_alice.locator("#legal-panel-terms").inner_text().lower()

            # Tab 3: Imprint / Impressum
            page_alice.click("#legal-tab-imprint")
            page_alice.wait_for_selector("#legal-panel-imprint", state="visible", timeout=5000)
            assert page_alice.locator("#legal-operator-unconfigured-imprint").is_hidden()
            imprint_text = page_alice.locator("#legal-operator-dl").inner_text()
            for expected_val in (
                legal_env["LEGAL_OPERATOR_NAME"],
                legal_env["LEGAL_OPERATOR_ADDRESS"],
                legal_env["LEGAL_CONTACT_EMAIL"],
                legal_env["LEGAL_DPO_EMAIL"],
                legal_env["LEGAL_REGISTER_INFO"],
                legal_env["LEGAL_VAT_ID"],
                "fra",
            ):
                assert expected_val in imprint_text, f"Impressum missing {expected_val!r}: {imprint_text!r}"

            # Tab 4: Accessibility Statement (EAA / WCAG / EN 301 549)
            page_alice.click("#legal-tab-accessibility")
            page_alice.wait_for_selector("#legal-panel-accessibility", state="visible", timeout=5000)
            a11y_stmt = page_alice.locator("#legal-panel-accessibility").inner_text().lower()
            assert "en 301 549" in a11y_stmt and "eaa" in a11y_stmt

            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-legal[open]", state="hidden", timeout=5000)

            # Verify localized API responses: ?locale=de and ?locale=ar
            notice_de = ctx_alice.request.get(f"{rust_server.base_url}/api/compliance/legal-notice?locale=de")
            notice_ar = ctx_alice.request.get(f"{rust_server.base_url}/api/compliance/legal-notice?locale=ar")
            assert notice_de.status == 200 and notice_ar.status == 200
            nd = notice_de.json()
            na = notice_ar.json()
            assert nd["locale"] == "de" and na["locale"] == "ar"
            assert nd["operator_configured"] is True
            assert nd["mail_subprocessor_enabled"] is True
            assert nd["mail_subprocessor_name"] == "Resend"
            assert nd["mail_retention_max_entries"] == 100
            assert nd["hosting_region"] == "fra"

            record_pass(
                "7. Localized Legal Disclosures Center (Impressum + Resend Sub-Processor + EAA)",
                "All 4 legal tabs verified, live Impressum & Resend (100-entry) sub-processor shown, GET /api/compliance/legal-notice?locale=de & ?locale=ar verified",
            )

            # ==================================================================
            # SCENARIO 8: GDPR Art. 15 / 20 DSAR Portable JSON Export
            #             (Strict Art. 15(4) Surprise Shield Even When Admin Unhid Bought Presents!)
            # ==================================================================
            # Alice adds a shared subgroup wish for Rivera Family
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)
            page_alice.fill("#input-present-url", store_server.product_url("board-game-bundle"))
            page_alice.click("#btn-fetch-url")
            page_alice.wait_for_function(
                """() => document.getElementById('input-present-name')?.value?.trim() === 'Fireside Family Board Game Trio'""",
                timeout=10000,
            )
            page_alice.select_option("#select-present-target", label="My family: Rivera Family")
            page_alice.click("#btn-add-present")
            page_alice.locator(
                '#my-subgroup-wishlist-grid .present-card:has-text("Fireside Family Board Game Trio")'
            ).wait_for(state="visible", timeout=10000)

            # Alice updates Mail Preferences & sends a Test Email (so mail_prefs & mail_logs exist!)
            page_alice.click("#btn-mail-settings")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
            page_alice.click("#btn-save-mail-prefs")
            page_alice.wait_for_timeout(200)
            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/mail/test") and r.status == 200,
                timeout=10000,
            ):
                page_alice.click("#btn-send-test-email")
            page_alice.wait_for_timeout(200)
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=5000)

            # Alice sets a private budget (so budgets/ file exists for Alice!)
            page_alice.click("#tab-my-buying")
            page_alice.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            page_alice.locator('.budget-empty [data-action="open-edit-budgets"]').click()
            page_alice.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
            page_alice.fill("#input-total-budget", "250.00")
            page_alice.click("#btn-save-budgets")
            page_alice.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

            # Bob signs in, accepts cookies (so data/consents/user__<bob>.json exists for Scenario 12!),
            # joins group, claims & PURCHASES Alice's personal wish AND claims Rivera Family shared wish!
            ctx_bob = create_context(browser, {"width": 1440, "height": 900})
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-pr8")
            sign_in_via_google_oauth(page_bob, rust_server.base_url, "bob", "Bob Chen")
            bob_me = page_bob.evaluate("""async () => (await fetch('/api/me')).json()""")
            bob_id = (bob_me.get("user") or bob_me)["id"]

            if page_bob.locator("#cookie-banner").is_visible():
                with page_bob.expect_response(
                    lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                    timeout=10000,
                ):
                    page_bob.click("#btn-cookie-accept")
                page_bob.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

            page_bob.click("#btn-empty-join-group")
            page_bob.fill("#input-invite-code", invite_code)
            page_bob.click("#btn-submit-join")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

            bob_kettle = page_bob.locator('.present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
            bob_kettle.wait_for(state="visible", timeout=10000)
            bob_kettle.locator('[data-action="claim"]').click()
            bob_kettle.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            bob_game = page_bob.locator('.present-card:has-text("Fireside Family Board Game Trio")')
            bob_game.wait_for(state="visible", timeout=10000)
            bob_game.locator('[data-action="claim"]').click()
            bob_game.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            # Mark Alice's personal Kettle as PURCHASED!
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            kettle_buy_row = page_bob.locator('#my-buying-list .buying-item:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
            kettle_buy_row.wait_for(state="visible", timeout=10000)
            kettle_buy_row.locator('[data-action="toggle-purchase"]').click()
            kettle_buy_row.locator('[data-action="toggle-purchase"][aria-pressed="true"]').wait_for(state="visible", timeout=10000)

            # Alice explicitly toggles UNHIDE BOUGHT PRESENTS (reveal_own_claims = true)!
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#btn-toggle-admin-reveal", state="visible", timeout=10000)
            page_alice.click("#btn-toggle-admin-reveal")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
            page_alice.click("#btn-confirm-admin-reveal")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)
            page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)

            # Direct GET /api/compliance/export check + UI download check
            export_api = page_alice.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/export', { headers: { 'Accept': 'application/json' } });
                    return {
                        status: r.status,
                        cd: r.headers.get('content-disposition') || '',
                        cc: r.headers.get('cache-control') || '',
                        body: await r.json(),
                    };
                }"""
            )
            assert export_api["status"] == 200
            assert "attachment" in export_api["cd"] and "apresentforall-data-export.json" in export_api["cd"]
            assert "no-store" in export_api["cc"]

            export_json = export_api["body"]
            assert export_json["profile"]["id"] == alice_id
            assert export_json["consent"] is not None
            assert export_json["mail_preferences"]["user_id"] == alice_id
            assert len(export_json["mail_activity"]) >= 1
            assert len(export_json["my_budgets"]) >= 1
            assert "active_sessions" in export_json and len(export_json["active_sessions"]) >= 1, (
                f"Expected token-free active_sessions in DSAR export: {list(export_json.keys())}"
            )
            for sess in export_json["active_sessions"]:
                assert "created_at" in sess and "expires_at" in sess
                for secret_k in ("id", "session_id", "token", "secret", "cookie"):
                    assert secret_k not in sess, f"SECURITY VIOLATION: leaked session field {secret_k}: {sess}"
            assert len(export_json["groups"]) == 1
            g_entry = export_json["groups"][0]
            assert g_entry["is_creator"] is True and g_entry["is_admin"] is True and g_entry["reveal_own_claims"] is True

            wish_names = {w["name"] for w in export_json["my_wishes"]}
            assert "Handcrafted Ceramic Pour-Over Coffee Set" in wish_names
            assert "Fireside Family Board Game Trio" in wish_names

            # CRITICAL GDPR Art. 15(4) CHECK: ZERO buyer/claim/purchased keys even when reveal_own_claims == true!
            forbidden_hits = find_forbidden_keys(export_json["my_wishes"], "$.my_wishes")
            assert forbidden_hits == [], (
                f"GDPR Art. 15(4) VIOLATION: buyer fields leaked in DSAR export while admin reveal ON: {forbidden_hits}"
            )
            wishes_raw = json.dumps(export_json["my_wishes"])
            assert "Bob Chen" not in wishes_raw and bob_id not in wishes_raw

            # Verify UI download button in #modal-privacy-data
            page_alice.click("#btn-open-privacy-data")
            page_alice.wait_for_selector("#modal-privacy-data[open]", state="visible", timeout=10000)
            with page_alice.expect_download(timeout=10000) as dl_info:
                page_alice.click("#btn-export-my-data")
            dl = dl_info.value
            assert dl.suggested_filename == "apresentforall-data-export.json"
            dl_path = Path(dl.path())
            dl_parsed = json.loads(dl_path.read_text(encoding="utf-8"))
            assert find_forbidden_keys(dl_parsed["my_wishes"], "$.my_wishes") == []
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-privacy-data[open]", state="hidden", timeout=5000)

            results["metrics"]["dsar_export"] = {
                "filename": dl.suggested_filename,
                "reveal_own_claims_was_true": True,
                "my_wishes_count": len(export_json["my_wishes"]),
                "mail_activity_count": len(export_json["mail_activity"]),
                "budgets_count": len(export_json["my_budgets"]),
                "forbidden_buyer_keys_in_my_wishes": 0,
            }
            record_pass(
                "8. GDPR Art. 15/20 DSAR Portable JSON Export (Art. 15(4) Shield Even When Admin Unhid)",
                f"apresentforall-data-export.json verified (profile, consent, mail_prefs, {len(export_json['mail_activity'])} mail_activity, budgets, reveal_own_claims=true, 0 forbidden keys in {len(export_json['my_wishes'])} wishes)",
            )

            # ==================================================================
            # SCENARIO 9: GDPR Art. 17 Right to Erasure Across All 8 Plain-File Collections
            #             + Admin-Priority Creator Transfer + Empty Solo Circle GC
            # ==================================================================
            # Carol signs in, joins circle (regular member), and adds a wish that Alice claims!
            ctx_carol = create_context(browser, {"width": 1440, "height": 900})
            page_carol = ctx_carol.new_page()
            err_carol = PageErrorTracker(page_carol, "carol-pr8")
            sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
            if page_carol.locator("#cookie-banner").is_visible():
                page_carol.click("#btn-cookie-accept")
                page_carol.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

            page_carol.click("#btn-empty-join-group")
            page_carol.fill("#input-invite-code", invite_code)
            page_carol.click("#btn-submit-join")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            page_carol.fill("#input-present-url", store_server.product_url("merino-throw-blanket"))
            page_carol.click("#btn-fetch-url")
            page_carol.wait_for_function(
                """() => document.getElementById('input-present-name')?.value?.trim() === 'Woven Merino Wool Throw Blanket'""",
                timeout=10000,
            )
            page_carol.click("#btn-add-present")
            page_carol.locator('#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")').wait_for(
                state="visible", timeout=10000
            )

            # Alice promotes Bob to Group Admin (Carol remains regular member -> Bob must win creator transfer!)
            page_alice.reload(wait_until="networkidle")
            page_alice.select_option("#group-select", group_id)
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
            bob_row = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
            bob_row.wait_for(state="visible", timeout=10000)
            bob_row.locator('[data-action="toggle-member-admin"]').click()
            bob_row.locator('.role-badge--admin').wait_for(state="visible", timeout=10000)

            # Alice claims Carol's Merino Throw (to prove Art. 17 releases Alice's claims!)
            page_alice.click("#tab-others-wishlists")
            page_alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            carol_throw_alice = page_alice.locator('.present-card:has-text("Woven Merino Wool Throw Blanket")')
            carol_throw_alice.wait_for(state="visible", timeout=10000)
            carol_throw_alice.locator('[data-action="claim"]').click()
            carol_throw_alice.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            # Alice also creates a 2nd solo circle owned solely by Alice (must be deleted on disk!)
            page_alice.click("#btn-new-group")
            page_alice.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
            page_alice.fill("#input-group-name", "Alice Solo Circle")
            page_alice.click("#btn-submit-group")
            page_alice.wait_for_function(
                "() => document.getElementById('active-group-name')?.textContent?.trim() === 'Alice Solo Circle'",
                timeout=10000,
            )
            solo_group_id = page_alice.locator("#group-select").input_value()
            assert solo_group_id != group_id

            # Save Alice's session cookie BEFORE erasure to prove 401 afterward
            alice_session_cookie = next(
                (c["value"] for c in ctx_alice.cookies() if c["name"] == "apfa_session"),
                None,
            )
            assert alice_session_cookie

            # Confirm Alice's files exist on disk BEFORE erasure
            alice_user_file = data_dir / "users" / f"{alice_id}.json"
            alice_consent_file = data_dir / "consents" / f"user__{alice_id}.json"
            alice_mail_prefs_file = data_dir / "mail_prefs" / f"{alice_id}.json"
            alice_mail_logs_file = data_dir / "mail_logs" / f"{alice_id}.json"
            solo_group_file = data_dir / "groups" / f"{solo_group_id}.json"
            assert alice_user_file.is_file()
            assert alice_consent_file.is_file()
            assert alice_mail_prefs_file.is_file()
            assert alice_mail_logs_file.is_file()
            assert solo_group_file.is_file()
            assert len(list((data_dir / "budgets").rglob(f"*{alice_id}*.json"))) >= 1

            # Alice opens #modal-privacy-data and tests confirmation gating
            page_alice.click("#btn-open-privacy-data")
            page_alice.wait_for_selector("#modal-privacy-data[open]", state="visible", timeout=10000)
            assert page_alice.locator("#btn-confirm-erase-account").is_disabled()
            page_alice.fill("#input-erase-account-confirm", "DELETE MY ACCOUNT")
            assert page_alice.locator("#btn-confirm-erase-account").is_disabled(), (
                "Erase CTA must remain disabled until acknowledgment checkbox is checked"
            )
            page_alice.check("#input-erase-account-ack")
            assert not page_alice.locator("#btn-confirm-erase-account").is_disabled()

            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/compliance/account") and r.request.method == "DELETE" and r.status == 200,
                timeout=10000,
            ) as erase_resp:
                page_alice.click("#btn-confirm-erase-account")
            erased = erase_resp.value.json()["erased"]
            assert erased["erased_user_id"] == alice_id
            assert erased["sessions_revoked"] >= 1
            assert erased["claims_released"] >= 1
            assert erased["presents_deleted"] >= 1
            assert erased["groups_left"] == 1
            assert erased["groups_deleted"] == 1
            assert erased["budgets_deleted"] >= 1
            assert erased["consents_deleted"] >= 1
            assert erased["mail_preferences_deleted"] is True
            assert erased["mail_activity_deleted"] is True

            # Alice immediately signed out to #auth-view & old session cookie -> 401
            page_alice.wait_for_selector("#auth-view", state="visible", timeout=10000)
            old_sess_status = page_alice.evaluate(
                """async (sid) => {
                    document.cookie = `apfa_session=${sid}; Path=/`;
                    const r = await fetch('/api/me');
                    return r.status;
                }""",
                alice_session_cookie,
            )
            assert old_sess_status == 401, f"Erased user's old session must return 401, got {old_sess_status}"

            # Verify ALL Alice plain files are wiped on disk!
            assert not alice_user_file.exists(), f"{alice_user_file} still exists!"
            assert not alice_consent_file.exists(), f"{alice_consent_file} still exists!"
            assert not alice_mail_prefs_file.exists(), f"{alice_mail_prefs_file} still exists!"
            assert not alice_mail_logs_file.exists(), f"{alice_mail_logs_file} still exists!"
            assert not solo_group_file.exists(), f"Empty solo circle {solo_group_file} still exists!"
            assert list((data_dir / "budgets").rglob(f"*{alice_id}*.json")) == []
            assert [
                f for f in (data_dir / "sessions").glob("*.json")
                if json.loads(f.read_text()).get("user_id") == alice_id
            ] == []

            # Verify surviving circle on disk: co-admin Bob promoted to Creator, Alice scrubbed!
            surviving_group_disk = json.loads((data_dir / "groups" / f"{group_id}.json").read_text())
            assert surviving_group_disk["created_by"] == bob_id, (
                f"Expected co-admin Bob ({bob_id}) promoted to created_by, got {surviving_group_disk['created_by']}"
            )
            assert alice_id not in surviving_group_disk["member_ids"]
            assert alice_id not in surviving_group_disk.get("admin_ids", [])
            assert alice_id not in surviving_group_disk.get("admin_reveal_own_claims", [])

            # Reload Bob -> verify Bob sees Creator badge & Carol's Merino Throw is Available (released!)
            page_bob.reload(wait_until="networkidle")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            assert "Creator" in page_bob.locator("#active-group-role-badge").inner_text()
            bob_group_api = page_bob.evaluate(
                f"""async () => (await fetch('/api/groups/{group_id}')).json()"""
            )["group"]
            assert bob_group_api["is_creator"] is True and bob_group_api["is_admin"] is True

            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            carol_throw_bob = page_bob.locator('.present-card:has-text("Woven Merino Wool Throw Blanket")')
            carol_throw_bob.wait_for(state="visible", timeout=10000)
            carol_throw_bob.locator('.status-badge:has-text("Available")').wait_for(state="visible", timeout=10000)

            results["metrics"]["gdpr_erasure"] = {
                "erased": erased,
                "old_session_status": old_sess_status,
                "co_admin_bob_promoted_creator": True,
                "solo_circle_deleted_on_disk": True,
                "alice_claim_released_to_available": True,
            }
            record_pass(
                "9. GDPR Art. 17 Right to Erasure Across All 8 Collections + Admin-Priority Transfer",
                f"All Alice files wiped on disk, old session=401, empty solo circle deleted, co-admin Bob promoted to creator ({bob_id}), Carol's wish released to Available",
            )

            # ==================================================================
            # SCENARIO 10: WCAG 2.2 AA / EAA Accessibility Features
            # ==================================================================
            # Focus #btn-new-group, press Alt+a -> #modal-a11y opens, Tab/Shift+Tab trap, Escape restores!
            page_bob.locator("#btn-new-group").focus()
            page_bob.keyboard.press("Alt+a")
            page_bob.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)
            assert page_bob.evaluate("() => document.getElementById('modal-a11y').contains(document.activeElement)")

            focused_seq: list[str] = []
            for _ in range(12):
                st = page_bob.evaluate(
                    """() => ({
                        inside: document.getElementById('modal-a11y').contains(document.activeElement),
                        id: document.activeElement?.id || document.activeElement?.className || '',
                    })"""
                )
                assert st["inside"], f"Focus escaped #modal-a11y on Tab: {st}"
                focused_seq.append(st["id"])
                page_bob.keyboard.press("Tab")
            assert len(set(focused_seq)) >= 4 and len(focused_seq) > len(set(focused_seq))

            # Shift+Tab also stays trapped inside #modal-a11y
            for _ in range(3):
                page_bob.keyboard.press("Shift+Tab")
                assert page_bob.evaluate("() => document.getElementById('modal-a11y').contains(document.activeElement)")

            page_bob.keyboard.press("Escape")
            page_bob.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)
            page_bob.wait_for_timeout(80)
            assert page_bob.evaluate("() => document.activeElement?.id || ''") == "btn-new-group", (
                "Escape from #modal-a11y must restore focus back to #btn-new-group!"
            )

            # Re-open #modal-a11y and enable ALL 4 accessibility modes
            page_bob.keyboard.press("Alt+a")
            page_bob.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)
            page_bob.check("#toggle-a11y-high-contrast")
            page_bob.select_option("#select-a11y-text-scale", "130")
            page_bob.check("#toggle-a11y-reduced-motion")
            page_bob.check("#toggle-a11y-reading-spacing")

            a11y_attrs = page_bob.evaluate(
                """() => ({
                    contrast: document.documentElement.getAttribute('data-contrast'),
                    textScale: document.documentElement.getAttribute('data-text-scale'),
                    reducedMotion: document.documentElement.getAttribute('data-reduced-motion'),
                    readingSpacing: document.documentElement.getAttribute('data-reading-spacing'),
                })"""
            )
            assert a11y_attrs == {
                "contrast": "high",
                "textScale": "130",
                "reducedMotion": "true",
                "readingSpacing": "true",
            }, f"Unexpected a11y DOM attributes: {a11y_attrs}"
            assert_no_horizontal_overflow(page_bob, "desktop-a11y-modal-all-modes")

            page_bob.keyboard.press("Escape")
            page_bob.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)

            hc_heading_contrast = measure_contrast(page_bob, "#active-group-name")
            assert hc_heading_contrast["ratio"] >= 15.0, (
                f"Expected High Contrast >= 15:1 (up to 21:1 AAA), got {hc_heading_contrast}"
            )
            page_bob.wait_for_timeout(80)
            reading_metrics = page_bob.evaluate(
                """() => {
                    const cs = getComputedStyle(document.body);
                    const fs = parseFloat(cs.fontSize);
                    const lh = parseFloat(cs.lineHeight);
                    return {
                        htmlAttr: document.documentElement.getAttribute('data-reading-spacing'),
                        htmlDir: document.documentElement.dir,
                        fontSize: fs,
                        lineHeightRatio: +(lh / fs).toFixed(2),
                        letterSpacing: parseFloat(cs.letterSpacing) || 0,
                        wordSpacing: parseFloat(cs.wordSpacing) || 0,
                    };
                }"""
            )
            assert reading_metrics["lineHeightRatio"] >= 1.5, f"WCAG 1.4.12 line-height < 1.5: {reading_metrics}"
            assert reading_metrics["letterSpacing"] > 0 and reading_metrics["wordSpacing"] > 0, (
                f"WCAG 1.4.12 letter/word spacing not increased: {reading_metrics}"
            )
            assert_no_horizontal_overflow(page_bob, "desktop-1440-hc-130-reading")

            # Verify #a11y-live-polite updates on tab switch
            page_bob.click("#tab-people-families")
            page_bob.wait_for_timeout(120)
            live_polite_text = page_bob.locator("#a11y-live-polite").inner_text().strip()
            assert len(live_polite_text) > 0, "Expected #a11y-live-polite to announce tab switch"

            results["metrics"]["accessibility"] = {
                "alt_a_shortcut": True,
                "focus_trap_and_restore": True,
                "high_contrast_ratio": hc_heading_contrast["ratio"],
                "reading_metrics": reading_metrics,
                "live_polite_announcement": live_polite_text,
            }
            record_pass(
                "10. WCAG 2.2 AA / EAA Accessibility Features",
                f"Alt+A + focus trap + Escape restore, High Contrast={hc_heading_contrast['ratio']}:1 AAA, 130% scale, line-height={reading_metrics['lineHeightRatio']}, letter/word spacing active, #a11y-live-polite='{live_polite_text}'",
            )

            # ==================================================================
            # SCENARIO 11: Responsive (1440x900 & 390x844) + Fitts's Law (>= 44px) + 0 Errors
            # ==================================================================
            fitts_targets: dict[str, float] = {}
            for name, sel in (
                ("a11y_header_btn", "#btn-a11y-app"),
                ("lang_select_app", "#lang-select-app"),
                ("mail_header_btn", "#btn-mail-settings"),
                ("tab_my_wishlist", "#tab-my-wishlist"),
            ):
                box = page_bob.locator(sel).bounding_box()
                assert box is not None and box["height"] >= 44.0, (
                    f"Fitts's Law violation on {name} ({sel}): {box}"
                )
                fitts_targets[name] = round(box["height"], 1)

            # Check #modal-privacy-data CTA heights & overflow on desktop + 390px mobile under 130% HC!
            page_bob.click("#btn-open-privacy-data")
            page_bob.wait_for_selector("#modal-privacy-data[open]", state="visible", timeout=10000)
            fitts_targets["export_my_data_btn"] = round(
                page_bob.locator("#btn-export-my-data").bounding_box()["height"], 1
            )
            fitts_targets["erase_account_btn"] = round(
                page_bob.locator("#btn-confirm-erase-account").bounding_box()["height"], 1
            )
            assert fitts_targets["export_my_data_btn"] >= 44.0 and fitts_targets["erase_account_btn"] >= 44.0
            assert_no_horizontal_overflow(page_bob, "desktop-privacy-modal-hc-130")
            page_bob.keyboard.press("Escape")
            page_bob.wait_for_selector("#modal-privacy-data[open]", state="hidden", timeout=5000)

            # Switch Bob to 390x844 mobile under High Contrast + 130% Text Scale + Reading Spacing!
            page_bob.set_viewport_size({"width": 390, "height": 844})
            page_bob.wait_for_timeout(150)
            for tab_id in (
                "#tab-my-wishlist",
                "#tab-others-wishlists",
                "#tab-my-buying",
                "#tab-people-families",
                "#tab-group-status",
            ):
                page_bob.click(tab_id)
                assert_no_horizontal_overflow(page_bob, f"mobile-390-hc-130-{tab_id}")

            # Open Legal, Privacy, A11y modals on 390px mobile -> 0px overflow
            page_bob.locator('footer.app-footer [data-open-legal="privacy"]').click()
            page_bob.wait_for_selector("#modal-legal[open]", state="visible", timeout=5000)
            assert_no_horizontal_overflow(page_bob, "mobile-390-legal-modal")
            page_bob.keyboard.press("Escape")
            page_bob.wait_for_selector("#modal-legal[open]", state="hidden", timeout=5000)

            page_bob.click("#btn-open-privacy-data")
            page_bob.wait_for_selector("#modal-privacy-data[open]", state="visible", timeout=5000)
            assert_no_horizontal_overflow(page_bob, "mobile-390-privacy-modal")
            page_bob.keyboard.press("Escape")
            page_bob.wait_for_selector("#modal-privacy-data[open]", state="hidden", timeout=5000)

            # Mobile 390px cookie banner check on a fresh anonymous page
            ctx_m = create_context(browser, {"width": 390, "height": 844})
            page_m = ctx_m.new_page()
            err_m = PageErrorTracker(page_m, "mobile-anon")
            page_m.goto(rust_server.base_url, wait_until="networkidle")
            page_m.wait_for_selector("#cookie-banner", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_m, "mobile-390-cookie-banner")
            err_m.assert_clean()
            ctx_m.close()

            page_bob.set_viewport_size({"width": 1440, "height": 900})
            for tracker in (err_alice, err_bob, err_carol):
                tracker.assert_clean()

            results["metrics"]["fitts_heights_px"] = fitts_targets
            record_pass(
                "11. Responsive (1440x900 & 390x844) + Fitts's Law (>= 44px) + Zero Console/Page Errors",
                f"0px overflow across desktop & 390px mobile (EN, AR RTL, HC+130%+Reading, all modals & cookie banner), min Fitts={min(fitts_targets.values())}px >= 44px, 0 errors",
            )

            # ==================================================================
            # SCENARIO 12: Plain-File Persistence Across Hard Rust Server Restart
            # ==================================================================
            bob_consent_file = data_dir / "consents" / f"user__{bob_id}.json"
            assert bob_consent_file.is_file(), f"Missing Bob consent file on disk: {bob_consent_file}"
            bob_consent_disk = json.loads(bob_consent_file.read_text(encoding="utf-8"))
            assert bob_consent_disk["subject_key"] == f"user:{bob_id}"
            assert bob_consent_disk["preferences"] is True
            assert bob_consent_disk["external_media"] is True
            assert bob_consent_disk["updated_at"] and bob_consent_disk["expires_at"]

            old_pid = rust_server.proc.pid if rust_server.proc else None
            rust_server.restart()
            new_pid = rust_server.proc.pid if rust_server.proc else None
            assert old_pid != new_pid

            page_bob.reload(wait_until="networkidle")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            assert page_bob.locator("#cookie-banner").is_hidden()

            bob_consent_after = page_bob.evaluate(
                """async () => (await fetch('/api/compliance/consent')).json()"""
            )["consent"]
            assert bob_consent_after["has_choice"] is True
            assert bob_consent_after["preferences"] is True
            assert bob_consent_after["external_media"] is True
            assert bob_consent_after["ttl_days"] == 180
            assert bob_consent_after["expires_at"] == bob_consent_disk["expires_at"]
            assert "Creator" in page_bob.locator("#active-group-role-badge").inner_text()

            err_bob.assert_clean()
            err_carol.assert_clean()
            ctx_alice.close()
            ctx_bob.close()
            ctx_carol.close()
            browser.close()

            results["metrics"]["persistence_restart"] = {
                "old_pid": old_pid,
                "new_pid": new_pid,
                "bob_consent_file": bob_consent_file.name,
                "ttl_days": bob_consent_after["ttl_days"],
                "expires_at": bob_consent_after["expires_at"],
            }
            record_pass(
                "12. Plain-File Persistence Across Hard Rust Server Restart",
                f"PID {old_pid}->{new_pid}, {bob_consent_file.name} (180d TTL) & promoted creator circle persisted cleanly",
            )

    finally:
        rust_server.stop()
        resend_server.stop()
        store_server.stop()
        oauth_server.stop()
        tmp_dir.cleanup()

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = PROOFS_DIR / "pr8_compliance_e2e_report.json"
    results["summary"] = {
        "total": len(results["checks"]),
        "passed": sum(1 for c in results["checks"] if c["status"] == "PASS"),
        "failed": sum(1 for c in results["checks"] if c["status"] != "PASS"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    report_path.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return results


if __name__ == "__main__":
    print("=== Running PR #8 Comprehensive 12-Scenario Compliance, i18n & A11y E2E Suite ===", flush=True)
    try:
        summary = run_pr8_compliance_suite()
        s = summary["summary"]
        print(
            f"\nALL {s['passed']}/{s['total']} PR #8 E2E SCENARIOS PASSED! "
            f"Report -> {PROOFS_DIR / 'pr8_compliance_e2e_report.json'}",
            flush=True,
        )
    except Exception:
        traceback.print_exc()
        sys.exit(1)
