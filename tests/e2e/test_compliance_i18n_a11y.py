"""
Comprehensive v3 Playwright E2E Test Suite:
Multi-Country Compliance, 6-Locale i18n + Arabic RTL, and WCAG 2.1 AA/AAA & EAA Accessibility.

Tests every regulatory, privacy, i18n, and accessibility control against the REAL compiled Rust server:
  1. Zero Third-Party Network Requests Before Consent (LG Muenchen / German DSGVO)
  2. CNIL / EDPB Equal-Prominence Cookie Banner + localStorage & external_media Enforcement
  3. Global Privacy Control (Sec-GPC: 1) Detection & Default Enforcement
  4. All 6 Locales (en, es, ca, fr, de, ar) + 533x6 Key Parity + Native Arabic RTL (dir="rtl")
  5. COPPA / GDPR Art. 8 Minor Safeguards (UI + Direct API Enforcement)
  6. Legal Disclosures Center (Privacy Policy, Terms, Impressum, Accessibility Statement)
  7. GDPR Art. 15/20 Data Export Preserves Surprise Shield (Personal + Subgroup Wishes)
  8. GDPR Art. 17 Account Erasure (Disk Cleanup + 401 Session + Zero-Deadlock Claim Release)
  9. WCAG 2.1 AA/AAA & EAA Accessibility Suite (Alt+A, Focus Trap, High Contrast, 130% Scale,
     Reading Spacing, Reduced Motion, Live Announcer, Semantic Landmarks & Heading Hierarchy)

Run directly:
  python3 tests/e2e/test_compliance_i18n_a11y.py
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    REPO_ROOT,
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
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


def measure_contrast(page: Page, selector: str, default_bg: tuple[float, float, float] = (255.0, 255.0, 255.0)) -> dict[str, Any]:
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
                text: (el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 48),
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
    """Run Node check to verify all 6 ES module dictionaries define 100% identical key sets."""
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
    assert base_count >= 500, f"Expected >= 500 translation keys, got {base_count}"
    for code, stats in report.items():
        assert stats["count"] == base_count and stats["missing"] == 0 and stats["extra"] == 0, (
            f"Locale parity failure for {code}: {stats}"
        )
    return report


def run_compliance_i18n_a11y_suite() -> dict[str, Any]:
    results: dict[str, Any] = {"checks": [], "metrics": {}}

    def record_pass(name: str, detail: str = "") -> None:
        results["checks"].append({"name": name, "status": "PASS", "detail": detail})
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""), flush=True)

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    tmp_dir = tempfile.TemporaryDirectory(prefix="apresentforall-v3-e2e-")
    data_dir = Path(tmp_dir.name)
    rust_server = RustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
    ).start()

    app_origin = urlparse(rust_server.base_url).netloc
    store_origin = urlparse(store_server.base_url).netloc

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # ==================================================================
            # 1. Zero Third-Party Network Requests Before Consent (LG Muenchen / DSGVO)
            # ==================================================================
            ctx_alice = create_context(browser, {"width": 1440, "height": 900})
            page_alice = ctx_alice.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-v3")

            third_party_initial: list[str] = []
            same_origin_initial: list[str] = []

            def track_initial_request(req: Any) -> None:
                parsed = urlparse(req.url)
                if parsed.scheme in ("http", "https"):
                    if parsed.netloc != app_origin:
                        third_party_initial.append(req.url)
                    else:
                        same_origin_initial.append(req.url)

            page_alice.on("request", track_initial_request)
            resp_home = page_alice.goto(rust_server.base_url, wait_until="networkidle")
            assert resp_home is not None and resp_home.status == 200
            page_alice.wait_for_selector("#auth-view", state="visible", timeout=10000)

            csp_header = resp_home.headers.get("content-security-policy", "")
            assert "fonts.googleapis.com" not in csp_header and "fonts.gstatic.com" not in csp_header, (
                f"CSP must not reference Google Fonts CDNs: {csp_header!r}"
            )
            perm_policy_home = resp_home.headers.get("permissions-policy", "")
            assert perm_policy_home and "camera=()" in perm_policy_home, (
                f"Missing or incomplete Permissions-Policy header on '/': {perm_policy_home!r}"
            )
            api_info_hdrs = page_alice.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/info');
                    return {
                        status: r.status,
                        permissionsPolicy: r.headers.get('permissions-policy') || '',
                    };
                }"""
            )
            assert api_info_hdrs["status"] == 200 and api_info_hdrs["permissionsPolicy"], (
                f"Missing Permissions-Policy header on /api/compliance/info: {api_info_hdrs}"
            )
            assert len(third_party_initial) == 0, (
                f"DSGVO VIOLATION: Non-same-origin requests fired before consent: {third_party_initial}"
            )
            page_alice.remove_listener("request", track_initial_request)
            results["metrics"]["third_party_requests_before_consent"] = len(third_party_initial)
            results["metrics"]["permissions_policy"] = perm_policy_home
            record_pass(
                "1. Zero Third-Party Network Requests Before Consent (LG Muenchen / DSGVO)",
                f"0 non-same-origin requests ({len(same_origin_initial)} same-origin assets), CSP & Permissions-Policy headers verified",
            )

            # ==================================================================
            # 2. CNIL / EDPB Equal-Prominence Cookie Banner + localStorage & external_media Enforcement
            # ==================================================================
            page_alice.wait_for_selector("#cookie-banner", state="visible", timeout=10000)
            reject_box = page_alice.locator("#btn-cookie-reject").bounding_box()
            accept_box = page_alice.locator("#btn-cookie-accept").bounding_box()
            assert reject_box is not None and accept_box is not None
            assert reject_box["height"] >= 44 and accept_box["height"] >= 44, (
                f"Cookie CTA height < 44px: reject={reject_box}, accept={accept_box}"
            )
            height_diff = abs(reject_box["height"] - accept_box["height"])
            assert height_diff <= 4.0, (
                f"Cookie CTAs must have equal height (diff <= 4px): reject={reject_box}, accept={accept_box}"
            )
            width_ratio = max(reject_box["width"], accept_box["width"]) / max(
                1.0, min(reject_box["width"], accept_box["width"])
            )
            assert width_ratio <= 2.2, (
                f"Cookie CTAs width ratio unbalanced: reject={reject_box}, accept={accept_box}"
            )
            btn_styles = page_alice.evaluate(
                """() => {
                    const r = getComputedStyle(document.getElementById('btn-cookie-reject'));
                    const a = getComputedStyle(document.getElementById('btn-cookie-accept'));
                    return {
                        reject: { bg: r.backgroundColor, color: r.color, fw: r.fontWeight, fs: r.fontSize },
                        accept: { bg: a.backgroundColor, color: a.color, fw: a.fontWeight, fs: a.fontSize },
                    };
                }"""
            )
            assert btn_styles["reject"] == btn_styles["accept"], (
                f"CNIL/EDPB equal prominence violation: {btn_styles}"
            )

            # Click Reject Non-Essential -> ZERO apfa_* keys in localStorage + persists across page.reload()!
            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                timeout=10000,
            ):
                page_alice.click("#btn-cookie-reject")
            page_alice.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

            page_alice.reload(wait_until="networkidle")
            page_alice.wait_for_selector("#auth-view", state="visible", timeout=10000)
            assert page_alice.locator("#cookie-banner").is_hidden(), (
                "BLOCKER-1 regression: #cookie-banner reappeared after reload following Reject!"
            )

            ls_keys_after_reject = page_alice.evaluate(
                """() => Object.keys(window.localStorage).filter(k => k.startsWith('apfa_'))"""
            )
            assert ls_keys_after_reject == [], (
                f"ePrivacy violation: localStorage has apfa_* keys after Reject: {ls_keys_after_reject}"
            )

            # Sign in as Alice while external_media == false & preferences == false
            sign_in_via_google_oauth(page_alice, rust_server.base_url, "alice", "Alice Rivera")
            alice_me = page_alice.evaluate("""async () => (await fetch('/api/me')).json()""")
            alice_id = (alice_me.get("user") or alice_me)["id"]

            # Create group "Compliance Family Circle"
            page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_alice.click("#btn-empty-create-group")
            page_alice.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
            page_alice.fill("#input-group-name", "Compliance Family Circle")
            page_alice.select_option("#select-group-currency", "EUR")
            page_alice.click("#btn-submit-group")
            page_alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            invite_code = page_alice.locator("#group-invite-code").inner_text().strip()
            group_id = page_alice.locator("#group-select").input_value()

            # Track any browser requests to mock_store_server (different origin port!)
            store_requests_while_off: list[str] = []

            def track_store_req(req: Any) -> None:
                if urlparse(req.url).netloc == store_origin:
                    store_requests_while_off.append(req.url)

            page_alice.on("request", track_store_req)

            # Add present from mock_store_server (server-side scrape returns cross-origin image URL)
            page_alice.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
            page_alice.click("#btn-fetch-url")
            page_alice.wait_for_function(
                """() => document.getElementById('input-present-name')?.value?.trim() === 'Handcrafted Ceramic Pour-Over Coffee Set'""",
                timeout=10000,
            )
            # Composer preview must show privacy caption, NOT an external <img>
            assert page_alice.locator("#preview-present-image-box .present-card__monogram-privacy").is_visible()
            assert page_alice.locator("#preview-present-image-box img").count() == 0

            page_alice.click("#btn-add-present")
            kettle_card = page_alice.locator('#my-wishlist-grid .present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
            kettle_card.wait_for(state="visible", timeout=10000)
            page_alice.wait_for_timeout(300)

            assert len(store_requests_while_off) == 0, (
                f"ePrivacy external_media violation: browser fetched cross-origin store media while OFF: {store_requests_while_off}"
            )
            assert kettle_card.locator(".present-card__monogram").is_visible()
            assert kettle_card.locator(".present-card__monogram-privacy").is_visible()
            assert kettle_card.locator("img").count() == 0
            page_alice.remove_listener("request", track_store_req)

            # Still ZERO apfa_* localStorage keys after creating group & adding wish
            ls_keys_still_empty = page_alice.evaluate(
                """() => Object.keys(window.localStorage).filter(k => k.startsWith('apfa_'))"""
            )
            assert ls_keys_still_empty == [], (
                f"Expected 0 apfa_* localStorage keys when preferences=false, got {ls_keys_still_empty}"
            )

            # Open #modal-cookie-prefs, enable preferences + external_media, save -> disk file + photo loads!
            page_alice.click("#btn-open-cookie-prefs")
            page_alice.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=10000)
            assert not page_alice.locator("#toggle-consent-preferences").is_checked()
            assert not page_alice.locator("#toggle-consent-external-media").is_checked()
            page_alice.check("#toggle-consent-preferences")
            page_alice.check("#toggle-consent-external-media")
            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                timeout=10000,
            ):
                page_alice.click("#btn-save-cookie-prefs")
            page_alice.wait_for_selector("#modal-cookie-prefs[open]", state="hidden", timeout=10000)

            # Verify consent audit file exists on disk at data/consents/<alice_id>.json
            alice_consent_file = data_dir / "consents" / f"{alice_id}.json"
            assert alice_consent_file.is_file(), f"Missing consent audit file on disk: {alice_consent_file}"
            alice_consent_disk = json.loads(alice_consent_file.read_text())
            assert alice_consent_disk["preferences"] is True
            assert alice_consent_disk["external_media"] is True

            # Verify product thumbnail now loads (naturalWidth > 0)
            page_alice.wait_for_function(
                """() => {
                    const img = document.querySelector('#my-wishlist-grid .present-card img');
                    return img && img.complete && img.naturalWidth > 0;
                }""",
                timeout=10000,
            )
            ls_keys_after_optin = page_alice.evaluate(
                """() => Object.keys(window.localStorage).filter(k => k.startsWith('apfa_'))"""
            )
            assert len(ls_keys_after_optin) >= 2, (
                f"Expected apfa_* localStorage keys after enabling preferences, got {ls_keys_after_optin}"
            )

            # Reload after opt-in and verify consent persists & banner stays hidden!
            page_alice.reload(wait_until="networkidle")
            page_alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            assert page_alice.locator("#cookie-banner").is_hidden(), (
                "BLOCKER-1 regression: #cookie-banner reappeared after reload following Accept!"
            )
            page_alice.wait_for_function(
                """() => {
                    const img = document.querySelector('#my-wishlist-grid .present-card img');
                    return img && img.complete && img.naturalWidth > 0;
                }""",
                timeout=10000,
            )

            results["metrics"]["cookie_banner"] = {
                "reject_height": round(reject_box["height"], 1),
                "accept_height": round(accept_box["height"], 1),
                "equal_visual_styles": True,
                "store_requests_while_media_off": 0,
                "alice_consent_file": alice_consent_file.name,
                "reload_persistence_verified": True,
            }
            record_pass(
                "2. CNIL / EDPB Equal-Prominence Cookie Banner + localStorage & external_media Enforcement",
                f"Reject/Accept={reject_box['height']:.0f}px equal styles, reload persistence verified, 0 store fetches while OFF, {alice_consent_file.name} persisted & thumbnail loaded on opt-in",
            )

            # ==================================================================
            # 3. Global Privacy Control (Sec-GPC: 1) — Auto-Suppression & Footer Indicator
            # ==================================================================
            ctx_gpc = browser.new_context(
                viewport={"width": 1440, "height": 900},
                extra_http_headers={"Sec-GPC": "1"},
            )
            page_gpc = ctx_gpc.new_page()
            err_gpc = PageErrorTracker(page_gpc, "gpc-visitor")
            page_gpc.goto(rust_server.base_url, wait_until="networkidle")
            page_gpc.wait_for_selector("#auth-view", state="visible", timeout=10000)

            gpc_info = page_gpc.evaluate("""async () => (await fetch('/api/compliance/info')).json()""")
            assert gpc_info["gpc_detected"] is True, f"Expected gpc_detected=true, got {gpc_info}"

            # CCPA 11 CCR § 7025 (BLOCKER-2): upsell banner MUST be suppressed; calm footer indicator visible!
            assert page_gpc.locator("#cookie-banner").is_hidden(), (
                "BLOCKER-2 violation: #cookie-banner MUST be auto-suppressed when Sec-GPC: 1 is active!"
            )
            assert page_gpc.locator("#gpc-footer-badge-auth").is_visible(), (
                "Expected #gpc-footer-badge-auth visible in footer when Sec-GPC: 1 is active!"
            )

            # Open Cookie Settings from footer -> modal shows GPC badge & optional toggles default OFF
            page_gpc.click("#btn-open-cookie-prefs-auth")
            page_gpc.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=10000)
            assert page_gpc.locator("#cookie-prefs-gpc-badge").is_visible(), (
                "Expected #cookie-prefs-gpc-badge visible inside #modal-cookie-prefs under Sec-GPC: 1"
            )
            assert not page_gpc.locator("#toggle-consent-preferences").is_checked()
            assert not page_gpc.locator("#toggle-consent-external-media").is_checked()

            # Verify server enforces GPC opt-out when explicit_user_choice is false
            gpc_post = page_gpc.evaluate(
                """async () => {
                    const r = await fetch('/api/compliance/consent', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
                        body: JSON.stringify({ preferences: true, external_media: true, explicit_user_choice: false })
                    });
                    return { status: r.status, body: await r.json() };
                }"""
            )
            assert gpc_post["status"] == 200
            assert gpc_post["body"]["consent"]["preferences"] is False
            assert gpc_post["body"]["consent"]["external_media"] is False
            assert gpc_post["body"]["consent"]["gpc_honored"] is True
            err_gpc.assert_clean()
            ctx_gpc.close()

            record_pass(
                "3. Global Privacy Control (Sec-GPC: 1)",
                "GET /api/compliance/info gpc_detected=true, #cookie-banner auto-suppressed, #gpc-footer-badge-auth & #cookie-prefs-gpc-badge visible, toggles OFF, server enforces GPC opt-out",
            )

            # ==================================================================
            # 4. All 6 Locales (en, es, ca, fr, de, ar) + Native Arabic RTL (dir="rtl")
            # ==================================================================
            parity_report = check_locale_dictionary_parity()
            results["metrics"]["i18n_parity"] = parity_report

            expected_locales = [
                ("en", "ltr", "My Wishlist", "€68.00"),
                ("es", "ltr", "Mi Lista", "68,00"),
                ("ca", "ltr", "La Meva Llista", "68,00"),
                ("fr", "ltr", "Ma Liste", "68,00"),
                ("de", "ltr", "Meine Liste", "68,00"),
                ("ar", "rtl", "قائمتي", "68"),
            ]
            seen_locale_snapshots: dict[str, dict[str, Any]] = {}
            for code, expected_dir, expected_tab_label, expected_price_sub in expected_locales:
                page_alice.select_option("#select-locale-app", code)
                page_alice.wait_for_function(
                    """([c, d]) => document.documentElement.lang === c && document.documentElement.dir === d""",
                    arg=[code, expected_dir],
                    timeout=5000,
                )
                tab_label = page_alice.locator("#tab-my-wishlist .workspace-tab__label").inner_text().strip()
                assert expected_tab_label in tab_label, (
                    f"Locale {code}: expected tab label containing {expected_tab_label!r}, got {tab_label!r}"
                )
                price_badge_text = page_alice.locator("#my-wishlist-grid .price-badge").first.inner_text().strip()
                # Check digit localization / formatting (Arabic uses Western or Eastern digits depending on ICU)
                has_expected_price = (expected_price_sub in price_badge_text) or (code == "ar" and ("٦٨" in price_badge_text or "68" in price_badge_text))
                assert has_expected_price, (
                    f"Locale {code}: unexpected formatted currency {price_badge_text!r} (expected fragment {expected_price_sub!r})"
                )
                assert_no_horizontal_overflow(page_alice, f"locale-{code}-desktop")

                # Check legal modal heading translation too
                page_alice.locator('footer.app-footer [data-legal-tab="impressum"]').click()
                page_alice.wait_for_selector("#modal-legal[open]", state="visible", timeout=5000)
                legal_title = page_alice.locator("#modal-legal-title").inner_text().strip()
                assert len(legal_title) > 3
                page_alice.keyboard.press("Escape")
                page_alice.wait_for_selector("#modal-legal[open]", state="hidden", timeout=5000)

                seen_locale_snapshots[code] = {
                    "dir": expected_dir,
                    "tab_label": tab_label,
                    "price_sample": price_badge_text,
                    "legal_title": legal_title,
                }

            # Currently in Arabic ('ar', dir="rtl"): verify RTL ArrowLeft advances tabs & ArrowRight retreats!
            assert page_alice.evaluate("() => document.documentElement.dir") == "rtl"
            page_alice.locator("#tab-my-wishlist").focus()
            page_alice.keyboard.press("ArrowLeft")
            assert page_alice.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true", (
                "RTL Keyboard violation: ArrowLeft should advance from Tab 1 to Tab 2 in Arabic RTL!"
            )
            page_alice.keyboard.press("ArrowLeft")
            assert page_alice.locator("#tab-my-buying").get_attribute("aria-selected") == "true"
            page_alice.keyboard.press("ArrowRight")
            assert page_alice.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true"
            page_alice.keyboard.press("Home")
            assert page_alice.locator("#tab-my-wishlist").get_attribute("aria-selected") == "true"

            # Verify Arabic RTL 0px horizontal overflow on Mobile (390x844) across all 4 tabs
            page_alice.set_viewport_size({"width": 390, "height": 844})
            page_alice.wait_for_timeout(150)
            for tab_id in ("#tab-my-wishlist", "#tab-others-wishlists", "#tab-my-buying", "#tab-people-families"):
                page_alice.click(tab_id)
                assert_no_horizontal_overflow(page_alice, f"ar-rtl-mobile-{tab_id}")

            # Restore Desktop 1440x900 and English for subsequent structured assertions
            page_alice.set_viewport_size({"width": 1440, "height": 900})
            page_alice.select_option("#select-locale-app", "en")
            page_alice.wait_for_function("""() => document.documentElement.lang === 'en' && document.documentElement.dir === 'ltr'""")
            results["metrics"]["locales_verified"] = seen_locale_snapshots

            record_pass(
                "4. All 6 Locales (en, es, ca, fr, de, ar) + Native Arabic RTL (dir='rtl')",
                f"{parity_report['en']['count']}x6 keys (0 missing), Intl currencies verified, Arabic dir=rtl ArrowLeft advances tabs, 0px overflow on Desktop 1440px & Mobile 390px",
            )

            # ==================================================================
            # 5. COPPA / GDPR Art. 8 Minor Safeguards (UI + Direct API)
            # ==================================================================
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)

            # Create subgroup "Rivera Household" & assign Alice (so we also test subgroup export later)
            page_alice.click("#btn-new-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
            page_alice.fill("#input-subgroup-name", "Rivera Household")
            page_alice.click("#btn-save-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)

            alice_row = page_alice.locator('#people-list .person-row:has-text("Alice Rivera")')
            alice_row.wait_for(state="visible", timeout=10000)
            alice_row.locator('select[data-action="assign-subgroup"]').select_option(label="Rivera Household")
            page_alice.wait_for_timeout(300)

            # Test UI minor toggle inside #modal-managed-person
            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Leo Rivera")
            page_alice.fill("#input-person-email", "temp-should-clear@example.com")
            assert not page_alice.locator("#input-person-email").is_disabled()
            assert page_alice.locator("#minor-guardian-wrap").is_hidden()

            page_alice.check("#input-person-is-minor")
            assert page_alice.locator("#input-person-email").is_disabled(), (
                "COPPA/GDPR Art. 8 UI violation: #input-person-email must be disabled for minors"
            )
            assert page_alice.input_value("#input-person-email") == "", (
                "COPPA/GDPR Art. 8 UI violation: #input-person-email must be cleared when minor checked"
            )
            assert page_alice.locator("#minor-guardian-wrap").is_visible()
            assert page_alice.locator("#input-person-guardian-confirmed").is_visible()

            page_alice.check("#input-person-guardian-confirmed")
            page_alice.fill("#input-person-notes", "Age 7 · loves wooden trains")
            page_alice.select_option("#select-person-subgroup", label="Rivera Household")
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
            page_alice.locator('.person-row:has-text("Leo Rivera")').wait_for(state="visible", timeout=10000)

            # Direct API validation checks for COPPA / GDPR Art. 8 (via ctx_alice.request to keep page console spotless)
            minor_endpoint = f"{rust_server.base_url}/api/groups/{group_id}/managed-persons"
            r_no_guardian = ctx_alice.request.post(
                minor_endpoint,
                headers=CSRF_HEADERS,
                data={
                    "name": "Blocked Kid A",
                    "email": None,
                    "notes": "",
                    "subgroup_id": None,
                    "is_minor": True,
                    "guardian_confirmed": False,
                },
            )
            r_with_email = ctx_alice.request.post(
                minor_endpoint,
                headers=CSRF_HEADERS,
                data={
                    "name": "Blocked Kid B",
                    "email": "kid@example.com",
                    "notes": "",
                    "subgroup_id": None,
                    "is_minor": True,
                    "guardian_confirmed": True,
                },
            )
            r_valid_minor = ctx_alice.request.post(
                minor_endpoint,
                headers=CSRF_HEADERS,
                data={
                    "name": "Maya Rivera",
                    "email": None,
                    "notes": "Age 5",
                    "subgroup_id": None,
                    "is_minor": True,
                    "guardian_confirmed": True,
                },
            )
            assert r_no_guardian.status == 400, f"Expected 400: {r_no_guardian.status} {r_no_guardian.text()}"
            assert r_with_email.status == 400, f"Expected 400: {r_with_email.status} {r_with_email.text()}"
            assert r_valid_minor.status == 201, f"Expected 201: {r_valid_minor.status} {r_valid_minor.text()}"
            valid_minor_body = r_valid_minor.json()
            maya = next(
                (mp for mp in valid_minor_body["group"]["managed_persons"] if mp["name"] == "Maya Rivera"),
                None,
            )
            assert maya is not None, f"Maya Rivera missing from managed_persons: {valid_minor_body}"
            assert maya["email"] is None
            assert maya["is_minor"] is True
            assert maya["guardian_confirmed"] is True

            record_pass(
                "5. COPPA / GDPR Art. 8 Minor Safeguards (UI + Direct API)",
                "Email cleared & disabled in UI, guardian attestation shown; API rejected unconfirmed (400) & minor email (400), accepted valid minor (201)",
            )

            # ==================================================================
            # 6. Legal Disclosures Center (#modal-legal)
            # ==================================================================
            comp_info = page_alice.evaluate("""async () => (await fetch('/api/compliance/info')).json()""")
            page_alice.locator('footer.app-footer [data-legal-tab="privacy"]').click()
            page_alice.wait_for_selector("#modal-legal[open]", state="visible", timeout=10000)

            privacy_text = page_alice.locator("#legal-panel-privacy").inner_text().lower()
            assert "never sell or share" in privacy_text, f"Missing CCPA no-sale affirmation: {privacy_text!r}"
            assert "apfa_session" in privacy_text and "apfa_consent" in privacy_text

            page_alice.click("#legal-tab-terms")
            page_alice.wait_for_selector("#legal-panel-terms", state="visible", timeout=5000)
            assert "gdpr art. 8" in page_alice.locator("#legal-panel-terms").inner_text().lower()

            page_alice.click("#legal-tab-impressum")
            page_alice.wait_for_selector("#legal-panel-impressum", state="visible", timeout=5000)
            impressum_text = page_alice.locator("#legal-operator-dl").inner_text()
            for expected_field in (
                comp_info["operator"]["name"],
                comp_info["operator"]["address"],
                comp_info["operator"]["contact_email"],
                comp_info["operator"]["jurisdiction"],
                comp_info["policy_version"],
            ):
                assert expected_field in impressum_text, (
                    f"Impressum missing operator field {expected_field!r}: {impressum_text!r}"
                )

            page_alice.click("#legal-tab-accessibility")
            page_alice.wait_for_selector("#legal-panel-accessibility", state="visible", timeout=5000)
            a11y_stmt = page_alice.locator("#legal-panel-accessibility").inner_text().lower()
            assert "wcag 2.1" in a11y_stmt and "en 301 549" in a11y_stmt

            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-legal[open]", state="hidden", timeout=5000)

            record_pass(
                "6. Legal Disclosures Center (#modal-legal)",
                "All 4 tabs verified (Privacy + CCPA never sell or share + Cookie table, Terms, Impressum live operator metadata, Accessibility Statement)",
            )

            # ==================================================================
            # 7. GDPR Art. 15/20 Data Export Preserves Surprise Shield
            # ==================================================================
            # Alice adds a shared subgroup wish for Rivera Household
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)
            page_alice.fill("#input-present-url", store_server.product_url("board-game-bundle"))
            page_alice.click("#btn-fetch-url")
            page_alice.wait_for_function(
                """() => document.getElementById('input-present-name')?.value?.trim() === 'Fireside Family Board Game Trio'""",
                timeout=10000,
            )
            page_alice.select_option("#select-present-target", label="My family: Rivera Household")
            page_alice.click("#btn-add-present")
            page_alice.locator('#my-subgroup-wishlist-grid .present-card:has-text("Fireside Family Board Game Trio")').wait_for(
                state="visible", timeout=10000
            )

            # Bob signs in, opts into consent (creating data/consents/<bob_id>.json), joins group,
            # sets a private budget (creating data/budgets/ file), and claims BOTH Alice's personal & subgroup wishes!
            ctx_bob = create_context(browser, {"width": 1440, "height": 900})
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-v3")
            sign_in_via_google_oauth(page_bob, rust_server.base_url, "bob", "Bob Chen")
            bob_me = page_bob.evaluate("""async () => (await fetch('/api/me')).json()""")
            bob_id = (bob_me.get("user") or bob_me)["id"]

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

            # Claim Alice's personal Pour-Over Coffee Set wish
            bob_kettle_card = page_bob.locator('.present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
            bob_kettle_card.wait_for(state="visible", timeout=10000)
            bob_kettle_card.locator('[data-action="claim"]').click()
            bob_kettle_card.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            # Claim Rivera Household's shared Board Game wish
            bob_game_card = page_bob.locator('.present-card:has-text("Fireside Family Board Game Trio")')
            bob_game_card.wait_for(state="visible", timeout=10000)
            bob_game_card.locator('[data-action="claim"]').click()
            bob_game_card.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            # Bob sets a private budget so we can also prove budgets file is erased on Art. 17 deletion
            page_bob.click("#tab-my-buying")
            page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
            page_bob.fill("#input-total-budget", "200.00")
            page_bob.click("#btn-save-budgets")
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

            # Carol signs in and joins group (sees both wishes Claimed by Bob Chen)
            ctx_carol = create_context(browser, {"width": 1440, "height": 900})
            page_carol = ctx_carol.new_page()
            err_carol = PageErrorTracker(page_carol, "carol-v3")
            sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
            page_carol.click("#btn-cookie-accept")
            page_carol.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)
            page_carol.click("#btn-empty-join-group")
            page_carol.fill("#input-invite-code", invite_code)
            page_carol.click("#btn-submit-join")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_carol.click("#tab-others-wishlists")
            page_carol.locator('.present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set") .status-badge:has-text("Claimed by Bob Chen")').wait_for(state="visible", timeout=10000)
            page_carol.locator('.present-card:has-text("Fireside Family Board Game Trio") .status-badge:has-text("Claimed by Bob Chen")').wait_for(state="visible", timeout=10000)

            # Alice fetches GET /api/me/data-export directly (check headers + payload) AND clicks UI button!
            export_res = page_alice.evaluate(
                """async () => {
                    const r = await fetch('/api/me/data-export', { headers: { 'Accept': 'application/json' } });
                    return {
                        status: r.status,
                        contentDisposition: r.headers.get('content-disposition'),
                        cacheControl: r.headers.get('cache-control'),
                        body: await r.json(),
                    };
                }"""
            )
            assert export_res["status"] == 200
            cd = export_res["contentDisposition"] or ""
            assert "attachment" in cd and "apresentforall-my-data.json" in cd, (
                f"Unexpected Content-Disposition header: {cd!r}"
            )
            assert "no-store" in (export_res["cacheControl"] or "")

            export_json = export_res["body"]
            assert export_json["profile"]["id"] == alice_id
            assert export_json["consent"] is not None and export_json["consent"]["preferences"] is True
            assert len(export_json["groups"]) == 1
            # Enriched GDPR Art. 15/20 export (MAJOR-1): group_memberships & token-free active_sessions
            assert "group_memberships" in export_json and len(export_json["group_memberships"]) == 1, (
                f"Expected group_memberships in data export: {export_json.keys()}"
            )
            assert "active_sessions" in export_json and len(export_json["active_sessions"]) >= 1, (
                f"Expected active_sessions in data export: {export_json.keys()}"
            )
            for sess in export_json["active_sessions"]:
                assert "created_at" in sess and "expires_at" in sess, f"Unexpected session metadata: {sess}"
                for secret_key in ("id", "session_id", "token", "secret", "cookie"):
                    assert secret_key not in sess, f"SECURITY VIOLATION: session token leaked in export: {sess}"

            wish_names = {w["name"] for w in export_json["my_wishes"]}
            assert "Handcrafted Ceramic Pour-Over Coffee Set" in wish_names, f"Missing personal wish in export: {wish_names}"
            assert "Fireside Family Board Game Trio" in wish_names, f"Missing subgroup wish in export: {wish_names}"

            forbidden_hits = find_forbidden_keys(export_json["my_wishes"], "$.my_wishes")
            assert forbidden_hits == [], (
                f"GDPR Art. 15(4) SURPRISE SHIELD VIOLATION in data export: {forbidden_hits}"
            )
            # Also verify Bob's name never leaks anywhere inside my_wishes
            wishes_raw = json.dumps(export_json["my_wishes"])
            assert "Bob Chen" not in wishes_raw and bob_id not in wishes_raw

            # Verify UI download trigger + Chained Modal Focus Restoration (MAJOR-5):
            # Privacy Center -> Manage Cookie Settings -> focus inside #modal-cookie-prefs -> Escape restores!
            page_alice.locator("#btn-open-privacy-center").focus()
            page_alice.click("#btn-open-privacy-center")
            page_alice.wait_for_selector("#modal-privacy-center[open]", state="visible", timeout=10000)
            with page_alice.expect_download(timeout=10000) as dl_info:
                page_alice.click("#btn-export-my-data")
            dl = dl_info.value
            assert dl.suggested_filename == "apresentforall-my-data.json"

            # Chained modal transition: Privacy Center -> Cookie Preferences
            page_alice.click("#btn-privacy-open-cookies")
            page_alice.wait_for_selector("#modal-cookie-prefs[open]", state="visible", timeout=5000)
            page_alice.wait_for_timeout(80)
            chained_focus_inside = page_alice.evaluate(
                """() => document.getElementById('modal-cookie-prefs').contains(document.activeElement)"""
            )
            assert chained_focus_inside, (
                "MAJOR-5 regression: chained modal transition stole focus back to background instead of #modal-cookie-prefs!"
            )
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-cookie-prefs[open]", state="hidden", timeout=5000)
            page_alice.wait_for_timeout(80)
            chained_restored_id = page_alice.evaluate("""() => document.activeElement?.id || ''""")
            assert chained_restored_id == "btn-open-privacy-center", (
                f"MAJOR-5 regression: Escape from chained modal did not restore focus to opener, got {chained_restored_id!r}"
            )

            results["metrics"]["gdpr_export"] = {
                "content_disposition": cd,
                "my_wishes_count": len(export_json["my_wishes"]),
                "group_memberships_count": len(export_json["group_memberships"]),
                "active_sessions_count": len(export_json["active_sessions"]),
                "forbidden_keys_in_my_wishes": 0,
            }
            record_pass(
                "7. GDPR Art. 15/20 Data Export Preserves Surprise Shield",
                f"Content-Disposition verified, {len(export_json['my_wishes'])} wishes + group_memberships + {len(export_json['active_sessions'])} token-free active_sessions exported, 0 forbidden buyer keys, chained modal focus verified",
            )

            # ==================================================================
            # 8. GDPR Art. 17 Account Erasure (DELETE /api/me/account)
            # ==================================================================
            # Save Bob's session cookie BEFORE erasure to prove 401 afterward
            bob_cookies = ctx_bob.cookies()
            bob_session_cookie = next((c["value"] for c in bob_cookies if c["name"] == "apfa_session"), None)
            assert bob_session_cookie, "Expected Bob's apfa_session cookie"

            # Verify Bob's files exist on disk BEFORE erasure
            bob_user_file = data_dir / "users" / f"{bob_id}.json"
            bob_consent_file = data_dir / "consents" / f"{bob_id}.json"
            bob_budget_files = list((data_dir / "budgets").rglob(f"*{bob_id}*.json"))
            assert bob_user_file.is_file(), f"Missing Bob user file before erasure: {bob_user_file}"
            assert bob_consent_file.is_file(), f"Missing Bob consent file before erasure: {bob_consent_file}"
            assert len(bob_budget_files) >= 1, "Expected Bob budget file before erasure"

            # Bob opens Privacy Center, types DELETE, erases account
            page_bob.click("#btn-open-privacy-center")
            page_bob.wait_for_selector("#modal-privacy-center[open]", state="visible", timeout=10000)
            assert page_bob.locator("#btn-delete-my-account").is_disabled()
            page_bob.fill("#input-delete-account-confirm", "delete")
            assert page_bob.locator("#btn-delete-my-account").is_disabled()
            page_bob.fill("#input-delete-account-confirm", "DELETE")
            assert not page_bob.locator("#btn-delete-my-account").is_disabled()

            with page_bob.expect_response(
                lambda r: r.url.endswith("/api/me/account") and r.request.method == "DELETE" and r.status == 200,
                timeout=10000,
            ) as erase_resp_info:
                page_bob.click("#btn-delete-my-account")
            erase_summary = erase_resp_info.value.json()["erased"]
            assert erase_summary["released_claims"] == 2, f"Expected 2 released claims, got {erase_summary}"
            assert erase_summary["deleted_budgets"] >= 1
            assert erase_summary["deleted_consents"] >= 1
            assert erase_summary["deleted_sessions"] >= 1

            page_bob.wait_for_selector("#auth-view", state="visible", timeout=10000)

            # Verify Bob's old session cookie now returns 401
            old_session_check = page_bob.evaluate(
                """async (sid) => {
                    document.cookie = `apfa_session=${sid}; Path=/`;
                    const r = await fetch('/api/me');
                    return r.status;
                }""",
                bob_session_cookie,
            )
            assert old_session_check == 401, f"Expected 401 for erased user's old session, got {old_session_check}"

            # Verify Bob's files are removed from disk
            assert not bob_user_file.exists(), f"Bob user file still on disk: {bob_user_file}"
            assert not bob_consent_file.exists(), f"Bob consent file still on disk: {bob_consent_file}"
            assert list((data_dir / "budgets").rglob(f"*{bob_id}*.json")) == [], "Bob budget files not removed!"
            remaining_bob_sessions = [
                f for f in (data_dir / "sessions").glob("*.json")
                if json.loads(f.read_text()).get("user_id") == bob_id
            ]
            assert remaining_bob_sessions == [], f"Bob session files not removed: {remaining_bob_sessions}"

            # Carol reloads Group Wishlists -> BOTH previously Bob-claimed wishes are now Available & claimable!
            page_carol.reload(wait_until="networkidle")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_carol.click("#tab-others-wishlists")
            page_carol.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

            carol_kettle = page_carol.locator('.present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
            carol_game = page_carol.locator('.present-card:has-text("Fireside Family Board Game Trio")')
            carol_kettle.locator('.status-badge:has-text("Available")').wait_for(state="visible", timeout=10000)
            carol_game.locator('.status-badge:has-text("Available")').wait_for(state="visible", timeout=10000)

            # Carol immediately claims Kettle (proving zero deadlock!)
            carol_kettle.locator('[data-action="claim"]').click()
            carol_kettle.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            results["metrics"]["gdpr_erasure"] = {
                "erased_summary": erase_summary,
                "old_session_status": old_session_check,
                "carol_reclaimed_after_release": True,
            }
            record_pass(
                "8. GDPR Art. 17 Account Erasure (DELETE /api/me/account)",
                f"User/session/budget/consent files removed, old session=401, {erase_summary['released_claims']} claims released & Carol immediately claimed Kettle",
            )

            # ==================================================================
            # 9. WCAG 2.1 AA/AAA & EAA Accessibility Suite
            # ==================================================================
            # Single-row Desktop 1440px header check at 100% scale (VISUAL MAJOR-5)
            header_box = page_alice.locator(".app-header__inner").bounding_box()
            assert header_box is not None and header_box["height"] <= 80, (
                f"VISUAL MAJOR-5 regression: .app-header__inner wrapped on 1440px desktop (height={header_box})"
            )

            # Assertive Live Region check (MAJOR-8): #a11y-alert-announcer (role="alert", aria-live="assertive")
            alert_attrs = page_alice.evaluate(
                """() => {
                    const el = document.getElementById('a11y-alert-announcer');
                    return el ? { role: el.getAttribute('role'), ariaLive: el.getAttribute('aria-live') } : null;
                }"""
            )
            assert alert_attrs == {"role": "alert", "ariaLive": "assertive"}, (
                f"MAJOR-8 violation: missing or invalid #a11y-alert-announcer: {alert_attrs}"
            )
            # Trigger a client-side validation error (empty URL/name submit) and verify assertive live region populates!
            page_alice.click("#btn-reset-present-form")
            page_alice.click("#btn-add-present")
            page_alice.wait_for_timeout(120)
            alert_text = page_alice.locator("#a11y-alert-announcer").inner_text().strip()
            assert len(alert_text) > 0, (
                "MAJOR-8 violation: #a11y-alert-announcer did not populate on error notification!"
            )

            # Open #modal-a11y via Alt+A shortcut from a known focused button -> verify focus trap & restoration!
            page_alice.locator("#btn-new-group").focus()
            page_alice.keyboard.press("Alt+a")
            page_alice.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)

            focus_inside = page_alice.evaluate(
                """() => document.getElementById('modal-a11y').contains(document.activeElement)"""
            )
            assert focus_inside, "Alt+A must move keyboard focus inside #modal-a11y"

            # Strict Focus Trap: press Tab 12 times and assert focus NEVER leaves #modal-a11y, and wraps!
            focused_ids_tab: list[str] = []
            for _ in range(12):
                state_tab = page_alice.evaluate(
                    """() => ({
                        inside: document.getElementById('modal-a11y').contains(document.activeElement),
                        id: document.activeElement?.id || document.activeElement?.className || '',
                    })"""
                )
                assert state_tab["inside"], f"Focus escaped #modal-a11y on Tab! active={state_tab}"
                focused_ids_tab.append(state_tab["id"])
                page_alice.keyboard.press("Tab")
            assert len(set(focused_ids_tab)) >= 4 and len(focused_ids_tab) > len(set(focused_ids_tab)), (
                f"Expected Tab focus to wrap inside #modal-a11y: {focused_ids_tab}"
            )

            # Escape closes dialog and restores focus back to #btn-new-group
            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)
            page_alice.wait_for_timeout(80)
            restored_id = page_alice.evaluate("""() => document.activeElement?.id || ''""")
            assert restored_id == "btn-new-group", (
                f"Expected Escape to restore focus to #btn-new-group, got {restored_id!r}"
            )

            # Re-open #modal-a11y and enable ALL 4 accessibility modes
            page_alice.keyboard.press("Alt+a")
            page_alice.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)
            page_alice.check("#toggle-a11y-contrast")
            page_alice.select_option("#select-a11y-font-scale", "130")
            page_alice.check("#toggle-a11y-motion")
            page_alice.check("#toggle-a11y-reading")

            # Verify #select-a11y-font-scale renders "130% — Extra Large" UNCLIPPED at 130% scale (VISUAL BLOCKER-1)
            select_fit = page_alice.evaluate(
                """() => {
                    const sel = document.getElementById('select-a11y-font-scale');
                    if (!sel) return null;
                    const cs = getComputedStyle(sel);
                    const rect = sel.getBoundingClientRect();
                    const canvas = document.createElement('canvas');
                    const ctx = canvas.getContext('2d');
                    ctx.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
                    const label = sel.options[sel.selectedIndex]?.text || '';
                    const textW = ctx.measureText(label).width;
                    const padL = parseFloat(cs.paddingLeft) || 0;
                    const padR = parseFloat(cs.paddingRight) || 0;
                    const available = rect.width - padL - padR;
                    return {
                        label,
                        rectWidth: Math.round(rect.width),
                        textWidth: Math.round(textW),
                        available: Math.round(available),
                        fits: available >= textW - 2,
                    };
                }"""
            )
            assert select_fit and select_fit["fits"], (
                f"VISUAL BLOCKER-1 regression: #select-a11y-font-scale clips option label at 130% scale: {select_fit}"
            )

            a11y_attrs = page_alice.evaluate(
                """() => ({
                    contrast: document.documentElement.dataset.contrast,
                    fontScale: document.documentElement.dataset.fontScale,
                    motion: document.documentElement.dataset.motion,
                    reading: document.documentElement.dataset.reading,
                })"""
            )
            assert a11y_attrs == {
                "contrast": "high",
                "fontScale": "130",
                "motion": "reduced",
                "reading": "enhanced",
            }, f"Unexpected a11y data attributes: {a11y_attrs}"

            # Live screen-reader announcer must have received non-empty text
            page_alice.wait_for_timeout(80)
            announcer_text = page_alice.locator("#a11y-announcer").inner_text().strip()
            assert len(announcer_text) > 0, "Expected non-empty live screen-reader announcement in #a11y-announcer"

            page_alice.keyboard.press("Escape")
            page_alice.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)

            # Measure live High Contrast WCAG AAA ratios!
            hc_ink = measure_contrast(page_alice, "#active-group-name")
            hc_primary_cta = measure_contrast(page_alice, "#btn-new-group")
            hc_shield = measure_contrast(page_alice, "#surprise-shield-banner .shield-banner__title")
            assert hc_ink["ratio"] >= 15.0, f"High contrast primary ink < 15:1: {hc_ink}"
            assert hc_primary_cta["ratio"] >= 7.0, f"High contrast primary CTA < 7:1 AAA: {hc_primary_cta}"
            assert hc_shield["ratio"] >= 7.0, f"High contrast Shield title < 7:1 AAA: {hc_shield}"

            # Check 0px horizontal overflow under 130% Text Scale + Reading Spacing + High Contrast on Desktop & Mobile!
            for tab_sel in ("#tab-my-wishlist", "#tab-others-wishlists", "#tab-my-buying", "#tab-people-families"):
                page_alice.click(tab_sel)
                assert_no_horizontal_overflow(page_alice, f"a11y-130-desktop-{tab_sel}")

            page_alice.set_viewport_size({"width": 390, "height": 844})
            page_alice.wait_for_timeout(150)
            for tab_sel in ("#tab-my-wishlist", "#tab-others-wishlists", "#tab-my-buying", "#tab-people-families"):
                page_alice.click(tab_sel)
                assert_no_horizontal_overflow(page_alice, f"a11y-130-mobile-{tab_sel}")

            page_alice.set_viewport_size({"width": 1440, "height": 900})
            page_alice.click("#tab-my-wishlist")

            # Semantic landmarks & unbroken heading hierarchy check
            semantics = page_alice.evaluate(
                """() => {
                    const isVisible = (el) => {
                        if (!el || el.hidden) return false;
                        if (el.closest('[hidden]') || el.closest('[aria-hidden="true"]') || el.closest('dialog:not([open])')) return false;
                        const cs = getComputedStyle(el);
                        return cs.display !== 'none' && cs.visibility !== 'hidden';
                    };
                    const mains = Array.from(document.querySelectorAll('main')).filter(isVisible);
                    const headers = Array.from(document.querySelectorAll('header')).filter(isVisible);
                    const footers = Array.from(document.querySelectorAll('footer')).filter(isVisible);
                    const headings = Array.from(document.querySelectorAll('h1, h2, h3, h4, h5, h6'))
                        .filter(isVisible)
                        .map(h => parseInt(h.tagName.slice(1), 10));
                    let skipped = [];
                    for (let i = 1; i < headings.length; i++) {
                        if (headings[i] > headings[i - 1] + 1) {
                            skipped.push([headings[i - 1], headings[i]]);
                        }
                    }
                    const skipHref = document.getElementById('skip-link')?.getAttribute('href') || '';
                    return {
                        visibleMains: mains.length,
                        visibleHeaders: headers.length,
                        visibleFooters: footers.length,
                        headings,
                        skipped,
                        skipHref,
                        activeMainId: mains[0]?.id || '',
                    };
                }"""
            )
            assert semantics["visibleMains"] == 1, f"Expected exactly 1 visible <main>: {semantics}"
            assert semantics["visibleHeaders"] == 1, f"Expected 1 visible <header>: {semantics}"
            assert semantics["visibleFooters"] == 1, f"Expected 1 visible <footer>: {semantics}"
            assert semantics["skipped"] == [], f"Skipped heading levels detected: {semantics}"
            assert semantics["skipHref"] == f"#{semantics['activeMainId']}", (
                f"Skip-link href {semantics['skipHref']!r} does not target active main #{semantics['activeMainId']}"
            )

            results["metrics"]["a11y"] = {
                "desktop_header_height_px": round(header_box["height"], 1),
                "font_scale_select_fit": select_fit,
                "high_contrast_ratios": {
                    "primary_ink": hc_ink["ratio"],
                    "primary_cta": hc_primary_cta["ratio"],
                    "surprise_shield": hc_shield["ratio"],
                },
                "announcer_sample": announcer_text,
                "alert_announcer_sample": alert_text,
                "semantics": semantics,
            }
            record_pass(
                "9. WCAG 2.1 AA/AAA & EAA Accessibility Suite",
                f"1440px header={header_box['height']:.0f}px (single-row), 130% select unclipped, assertive alert OK, Alt+A + Focus Trap + Escape restore verified, High Contrast ink={hc_ink['ratio']}:1 / CTA={hc_primary_cta['ratio']}:1 / Shield={hc_shield['ratio']}:1 AAA, 130%+Reading 0px overflow",
            )

            # Assert zero browser console/page/asset errors across all active contexts
            for tracker in (err_alice, err_bob, err_carol):
                tracker.assert_clean()

            ctx_alice.close()
            ctx_bob.close()
            ctx_carol.close()
            browser.close()

    finally:
        rust_server.stop()
        oauth_server.stop()
        store_server.stop()
        tmp_dir.cleanup()

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = PROOFS_DIR / "v3_compliance_e2e_report.json"
    report_path.write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"\nALL {len(results['checks'])}/9 v3 COMPLIANCE, i18n & A11Y E2E CHECKS PASSED!", flush=True)
    print(f"Report saved to: {report_path}", flush=True)
    return results


if __name__ == "__main__":
    try:
        run_compliance_i18n_a11y_suite()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
