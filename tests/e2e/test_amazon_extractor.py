"""
End-to-End Playwright Verification for URL Extraction, Currency Guard,
ePrivacy External-Media Gating, Edit/Target Modal Parity, and Multi-Locale RTL.

Default mode runs 100% deterministically against local mock HTTP servers
(zero external network dependency) and is both pytest-collectible and directly
runnable via:
  python3 tests/e2e/test_amazon_extractor.py

Set RUN_LIVE_AMAZON_E2E=1 to also run the live Amazon.es & Amazon.com smoke test.
"""

from __future__ import annotations

import html
import io
import json
import os
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from PIL import Image, ImageDraw
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer


def _make_sample_png(bg: str, accent: str) -> bytes:
    img = Image.new("RGB", (600, 420), bg)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([80, 60, 520, 360], radius=24, fill=accent, outline="#1E1B18", width=4)
    draw.ellipse([210, 120, 390, 300], fill="#FAF7F2", outline="#1E1B18", width=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class DeterministicStoreServer:
    """Local store serving EUR, USD, unverified-currency, 404, and binary responses."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._requested_port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.image_requests: list[str] = []
        self._images = {
            "/img/moka-eur.png": _make_sample_png("#F5EFE6", "#B8421B"),
            "/img/moka-usd.png": _make_sample_png("#EEF4F0", "#246342"),
            "/img/unverified.png": _make_sample_png("#F2EEF6", "#2C436E"),
        }

    @property
    def port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def start(self) -> "DeterministicStoreServer":
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send_html(self, body: str, status: int = 200) -> None:
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                path = urlparse(self.path).path

                if path in srv._images:
                    srv.image_requests.append(path)
                    raw = srv._images[path]
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if path == "/products/moka-eur":
                    img = srv.url("/img/moka-eur.png")
                    self._send_html(
                        f"""<!DOCTYPE html><html lang="es"><head>
                        <meta property="og:title" content="Bialetti Moka Express 6 Tazas" />
                        <meta property="og:description" content="Cafetera italiana de aluminio pulido para espresso auténtico." />
                        <meta property="og:image" content="{html.escape(img)}" />
                        <meta property="og:site_name" content="Tienda Café" />
                        <meta property="product:price:amount" content="34.90" />
                        <meta property="product:price:currency" content="EUR" />
                        </head><body><h1>Bialetti Moka Express 6 Tazas</h1></body></html>"""
                    )
                    return

                if path == "/products/moka-usd":
                    img = srv.url("/img/moka-usd.png")
                    self._send_html(
                        f"""<!DOCTYPE html><html lang="en"><head>
                        <meta property="og:title" content="Bialetti Moka Express 6-Cup (US)" />
                        <meta property="og:description" content="Classic Italian stovetop espresso maker in polished aluminum." />
                        <meta property="og:image" content="{html.escape(img)}" />
                        <meta property="og:site_name" content="US Coffee Co" />
                        <meta property="product:price:amount" content="44.50" />
                        <meta property="product:price:currency" content="USD" />
                        </head><body><h1>Bialetti Moka Express 6-Cup (US)</h1></body></html>"""
                    )
                    return

                if path == "/products/unverified-currency":
                    img = srv.url("/img/unverified.png")
                    ld = json.dumps(
                        {
                            "@context": "https://schema.org",
                            "@type": "Product",
                            "name": "Artisan Porcelain Dripper",
                            "description": "Hand-glazed ceramic coffee dripper with ribbed interior.",
                            "image": img,
                            "offers": {"@type": "Offer", "price": "25.00"},
                        }
                    )
                    self._send_html(
                        f"""<!DOCTYPE html><html lang="en"><head>
                        <meta property="og:site_name" content="Local Pottery" />
                        <script type="application/ld+json">{ld}</script>
                        </head><body><h1>Artisan Porcelain Dripper</h1></body></html>"""
                    )
                    return

                if path == "/products/manual.pdf":
                    raw = b"%PDF-1.7 sample"
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/pdf; secret=hidden-mime")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if path == "/products/missing":
                    self._send_html("<html><body>Not found</body></html>", status=404)
                    return

                self.send_error(HTTPStatus.NOT_FOUND, "Not found")

        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="deterministic-store", daemon=True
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


def create_circle_ui(page: Page, name: str, currency: str, desc: str) -> None:
    if page.locator("#btn-empty-create-group").is_visible():
        page.click("#btn-empty-create-group")
    else:
        page.click("#btn-new-group")
    page.wait_for_selector("#modal-create-group[open]")
    page.fill("#input-group-name", name)
    page.select_option("#select-group-currency", currency)
    page.fill("#input-group-desc", desc)
    page.click("#btn-submit-group")
    page.wait_for_selector("#modal-create-group", state="hidden", timeout=10000)
    page.wait_for_selector("#add-present-form", state="visible", timeout=10000)


def wait_for_preview_loaded(page: Page, img_selector: str) -> tuple[int, int]:
    page.wait_for_selector(img_selector, state="visible", timeout=15000)
    page.wait_for_function(
        f"""() => {{
            const img = document.querySelector({json.dumps(img_selector)});
            return img && img.complete && img.naturalWidth > 20 && img.naturalHeight > 20;
        }}""",
        timeout=15000,
    )
    dims = page.evaluate(
        f"""() => {{
            const img = document.querySelector({json.dumps(img_selector)});
            return [img.naturalWidth, img.naturalHeight];
        }}"""
    )
    return int(dims[0]), int(dims[1])


def fetch_in_composer(page: Page, raw_url: str, *, expected_status: int = 200) -> dict[str, Any]:
    page.fill("#input-present-url", raw_url)
    with page.expect_response(
        lambda r: "/api/presents/extract-url" in r.url and r.request.method == "POST",
        timeout=20000,
    ) as resp_info:
        page.click("#btn-fetch-url")
    resp = resp_info.value
    assert resp.status == expected_status, (
        f"Expected {expected_status} from extract-url, got {resp.status}: {resp.text()}"
    )
    if expected_status == 200:
        page.wait_for_function(
            """() => {
                const st = document.querySelector('#fetch-status');
                return st && (st.classList.contains('fetch-status--success') || st.classList.contains('fetch-status--warning'));
            }""",
            timeout=10000,
        )
    else:
        page.wait_for_function(
            """() => {
                const st = document.querySelector('#fetch-status');
                return st && st.classList.contains('fetch-status--error');
            }""",
            timeout=10000,
        )
    return resp.json()


def test_deterministic_url_extractor_privacy_currency_modals_and_i18n() -> None:
    """Deterministic end-to-end verification of URL extraction across all wish forms & locales."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        oauth = MockGoogleOAuthServer().start()
        store = DeterministicStoreServer().start()
        srv = RustAppServer(
            data_dir=tmp_path / "data",
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
        ).start()

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)
                ctx_desktop = create_context(browser, viewport={"width": 1440, "height": 900})
                page = ctx_desktop.new_page()
                tracker = PageErrorTracker(page, "extractor-desktop")

                # 1. Sign in as Alice & create EUR circle (default consent: external_media = false)
                sign_in_via_google_oauth(page, srv.base_url, "alice", "Alice Rivera")
                create_circle_ui(page, "Familia España (EUR)", "EUR", "Deterministic extractor test")

                # 2. Paste mobile share-text via real ClipboardEvent -> auto-fetch runs & ePrivacy gates preview!
                share_text = f"Mira esta cafetera en oferta: ({store.url('/products/moka-eur')})."
                with page.expect_response(
                    lambda r: "/api/presents/extract-url" in r.url and r.request.method == "POST",
                    timeout=15000,
                ) as paste_resp_info:
                    page.evaluate(
                        """(text) => {
                            const input = document.getElementById('input-present-url');
                            input.focus();
                            const dt = new DataTransfer();
                            dt.setData('text/plain', text);
                            const evt = new ClipboardEvent('paste', {
                                clipboardData: dt,
                                bubbles: true,
                                cancelable: true,
                            });
                            input.dispatchEvent(evt);
                        }""",
                        share_text,
                    )
                assert paste_resp_info.value.status == 200
                page.wait_for_function(
                    "() => document.querySelector('#fetch-status')?.classList.contains('fetch-status--success')",
                    timeout=10000,
                )
                assert page.input_value("#input-present-url") == store.url("/products/moka-eur")
                assert page.input_value("#input-present-name") == "Bialetti Moka Express 6 Tazas"
                assert page.input_value("#input-present-price") == "34.90"

                # ePrivacy check: cross-origin image MUST NOT be fetched before external_media consent!
                assert page.locator("#preview-present-image-box img").count() == 0, (
                    "GDPR/ePrivacy violation: remote preview <img> rendered before external_media consent!"
                )
                assert store.image_requests == [], (
                    f"GDPR/ePrivacy violation: remote image fetched pre-consent: {store.image_requests}"
                )
                assert page.locator("#preview-present-image-box .external-media-gate").is_visible()

                # Grant external_media consent -> preview MUST auto-refresh and load the image
                page.click("#btn-cookie-customize")
                page.wait_for_selector("#modal-cookie-prefs[open]", timeout=10000)
                page.check("#toggle-consent-external-media")
                with page.expect_response(
                    lambda r: r.url.endswith("/api/compliance/consent")
                    and r.request.method == "PUT"
                    and r.status == 200,
                    timeout=10000,
                ):
                    page.click("#btn-cookie-prefs-save")
                page.wait_for_selector("#modal-cookie-prefs", state="hidden", timeout=10000)

                w, h = wait_for_preview_loaded(page, "#preview-present-image-box img")
                assert w == 600 and h == 420
                assert "/img/moka-eur.png" in store.image_requests
                print("  [PASS] 1. Paste share-text auto-fetch + ePrivacy preview gating & consent auto-refresh")

                # 3. Save wish & verify inline composer validation
                page.click("#btn-add-present")
                page.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                wait_for_preview_loaded(page, "#my-wishlist-grid .present-card__img")
                link_height = page.evaluate(
                    "() => document.querySelector('#my-wishlist-grid .present-card__store-link').getBoundingClientRect().height"
                )
                assert link_height >= 44.0, f"Store link height {link_height}px < 44px"

                # Inline error on empty required field inside composer
                page.fill("#input-present-url", store.url("/products/moka-eur"))
                page.fill("#input-present-name", "")
                page.click("#btn-add-present")
                assert page.locator("#input-present-name-error").is_visible()
                assert page.locator("#input-present-name").get_attribute("aria-invalid") == "true"
                print("  [PASS] 2. Saved wish card (44px link + photo) + persistent inline validation")

                # 4. Cross-currency guard (USD in EUR circle) + Unverified currency hint
                usd_meta = fetch_in_composer(page, store.url("/products/moka-usd"))
                assert usd_meta["currency"] == "USD"
                assert page.input_value("#input-present-price") == "", (
                    "USD price must NOT silently populate EUR circle price field!"
                )
                note_loc = page.locator("#present-price-currency-note")
                assert note_loc.is_visible()
                note_text = note_loc.inner_text()
                assert "USD" in note_text and "EUR" in note_text

                # Unverified currency hint (price extracted without currency code)
                unv_meta = fetch_in_composer(page, store.url("/products/unverified-currency"))
                assert unv_meta["currency"] is None
                assert unv_meta["price_cents"] == 2500
                assert page.input_value("#input-present-price") == "25.00"
                assert note_loc.is_visible()
                assert "EUR" in note_loc.inner_text()

                # Binary non-HTML URL -> 400 error status without leaking secret MIME param
                fetch_in_composer(page, store.url("/products/manual.pdf"), expected_status=400)
                status_text = page.locator("#fetch-status").inner_text()
                assert "hidden-mime" not in status_text
                print("  [PASS] 3. EUR/USD currency guard + unverified currency hint + non-HTML error handling")

                # 5. Edit Present modal parity (locale-independent selector, dirty preservation, inline modal error)
                page.locator('#my-wishlist-grid [data-action="edit-present"]').first.click()
                page.wait_for_selector("#modal-edit-present[open]", timeout=10000)
                wait_for_preview_loaded(page, "#preview-edit-image-box img")

                # Fetch a 404 URL inside Edit modal -> error shown, saved title/desc/price preserved!
                page.fill("#edit-present-url", store.url("/products/missing"))
                with page.expect_response(
                    lambda r: "/api/presents/extract-url" in r.url and r.request.method == "POST",
                    timeout=15000,
                ) as edit_404_resp:
                    page.click("#btn-edit-fetch-url")
                assert edit_404_resp.value.status == 502
                page.wait_for_function(
                    "() => document.querySelector('#edit-fetch-status')?.classList.contains('fetch-status--error')",
                    timeout=10000,
                )
                assert page.input_value("#edit-present-name") == "Bialetti Moka Express 6 Tazas"
                assert page.input_value("#input-edit-price") == "34.90"

                # Clear required name inside Edit modal -> inline error MUST be visible inside <dialog>!
                page.fill("#edit-present-name", "")
                page.click("#modal-edit-present button[type='submit']")
                assert page.locator("#edit-present-name-error").is_visible(), (
                    "Inline error inside <dialog> must be visible above top-layer backdrop!"
                )
                page.click("#modal-edit-present [data-close-modal]")
                page.wait_for_selector("#modal-edit-present", state="hidden", timeout=10000)
                print("  [PASS] 4. Edit modal dirty preservation on 404 + visible inline <dialog> validation")

                # 6. Circle switch resets composer & USD circle accepts USD price cleanly
                create_circle_ui(page, "US Friends (USD)", "USD", "USD circle test")
                assert page.input_value("#input-present-url") == ""
                assert page.input_value("#input-present-name") == ""
                assert not page.locator("#present-price-currency-note").is_visible()

                fetch_in_composer(page, store.url("/products/moka-usd"))
                assert page.input_value("#input-present-price") == "44.50"
                assert not page.locator("#present-price-currency-note").is_visible()
                print("  [PASS] 5. Circle switch resets composer + USD circle accepts USD price")

                # 7. Spanish & Arabic RTL i18n verification + dir="ltr" on URL/price inputs
                page.select_option("#lang-select-app", "es")
                page.wait_for_function("() => document.documentElement.lang === 'es'", timeout=5000)
                fetch_in_composer(page, store.url("/products/moka-eur"))
                es_note = page.locator("#present-price-currency-note").inner_text()
                assert "EUR" in es_note and "USD" in es_note
                assert "Extracted" not in es_note, f"Hardcoded English leaked in Spanish locale: {es_note!r}"

                page.select_option("#lang-select-app", "ar")
                page.wait_for_function("() => document.documentElement.dir === 'rtl'", timeout=5000)
                assert page.locator("#input-present-url").get_attribute("dir") == "ltr"
                assert page.locator("#input-present-price").get_attribute("dir") == "ltr"
                ar_note = page.locator("#present-price-currency-note").inner_text()
                assert "EUR" in ar_note and "USD" in ar_note
                assert "Extracted" not in ar_note, f"Hardcoded English leaked in Arabic locale: {ar_note!r}"
                assert_no_horizontal_overflow(page, "desktop-arabic-rtl")

                # Switch back to English before JS unit helper check
                page.select_option("#lang-select-app", "en")
                page.wait_for_function("() => document.documentElement.lang === 'en'", timeout=5000)
                print("  [PASS] 6. Spanish & Arabic RTL localization + dir='ltr' URL/price inputs")

                # 8. Direct ES module unit checks for hardened frontend helpers in real Chromium
                js_results = page.evaluate(
                    """async () => {
                        const mod = await import('/js/components.js');
                        const checks = [];
                        const eq = (label, actual, expected) => {
                            if (JSON.stringify(actual) !== JSON.stringify(expected)) {
                                checks.push(`${label}: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
                            }
                        };

                        // parsePriceToCents
                        eq('eu dot thousands', mod.parsePriceToCents('1.299 €', { currency: 'EUR' }).value, 129900);
                        eq('eu comma dec', mod.parsePriceToCents('34,90 €', { currency: 'EUR' }).value, 3490);
                        eq('space thousands', mod.parsePriceToCents('1 299,50 €', { currency: 'EUR' }).value, 129950);
                        eq('arabic digits', mod.parsePriceToCents('٣٤٫٩٠', { currency: 'EUR' }).value, 3490);
                        eq('us dot dec', mod.parsePriceToCents('$1,299.99', { currency: 'USD' }).value, 129999);
                        eq('reject negative', mod.parsePriceToCents('-10.00', { currency: 'EUR' }).ok, false);
                        eq('reject bad space grp', mod.parsePriceToCents('12 34', { currency: 'EUR' }).ok, false);
                        eq('reject overflow', mod.parsePriceToCents('999999999', { currency: 'EUR' }).ok, false);

                        // sanitizeHttpUrl
                        eq('reject creds', mod.sanitizeHttpUrl('https://user:pass@example.com/a'), null);
                        eq('reject js scheme', mod.sanitizeHttpUrl('javascript:alert(1)'), null);
                        eq('accept https', mod.sanitizeHttpUrl('https://example.com/item'), 'https://example.com/item');

                        // normalizePastedStoreUrl
                        eq(
                            'balanced parens preserved',
                            mod.normalizePastedStoreUrl('See https://en.wikipedia.org/wiki/Coffee_(drink)!'),
                            'https://en.wikipedia.org/wiki/Coffee_(drink)'
                        );
                        eq(
                            'outer parens stripped',
                            mod.normalizePastedStoreUrl('(https://www.amazon.es/dp/B00004RFRU).'),
                            'https://www.amazon.es/dp/B00004RFRU'
                        );

                        return checks;
                    }"""
                )
                assert js_results == [], f"JS helper unit assertions failed: {js_results}"
                print("  [PASS] 7. Frontend JS helpers (parsePriceToCents, sanitizeHttpUrl, normalizePastedStoreUrl)")

                # 9. Mobile 390x844 responsive check in Arabic RTL & LTR
                ctx_mobile = create_context(browser, viewport={"width": 390, "height": 844})
                mpage = ctx_mobile.new_page()
                mtracker = PageErrorTracker(mpage, "extractor-mobile")
                sign_in_via_google_oauth(mpage, srv.base_url, "alice", "Alice Rivera")
                mpage.wait_for_selector("#add-present-form", state="visible", timeout=10000)
                assert_no_horizontal_overflow(mpage, "mobile-390-ltr")
                mpage.select_option("#lang-select-app", "ar")
                mpage.wait_for_function("() => document.documentElement.dir === 'rtl'", timeout=5000)
                assert_no_horizontal_overflow(mpage, "mobile-390-arabic-rtl")
                print("  [PASS] 8. Mobile 390x844 zero horizontal overflow (LTR + Arabic RTL)")

                unexpected_console = [
                    e
                    for e in tracker.console_errors
                    if "status of 400 (Bad Request)" not in e
                    and "status of 502 (Bad Gateway)" not in e
                ]
                assert not unexpected_console, f"Unexpected console errors: {unexpected_console}"
                assert not tracker.page_errors, f"Page errors: {tracker.page_errors}"
                assert not tracker.failed_assets, f"Failed assets: {tracker.failed_assets}"
                mtracker.assert_clean()

                ctx_mobile.close()
                ctx_desktop.close()
                browser.close()
        finally:
            srv.stop()
            store.stop()
            oauth.stop()


def test_live_amazon_smoke_optional() -> None:
    """Opt-in live Amazon.es & Amazon.com smoke test (RUN_LIVE_AMAZON_E2E=1)."""
    if os.environ.get("RUN_LIVE_AMAZON_E2E") != "1":
        return

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        oauth = MockGoogleOAuthServer().start()
        srv = RustAppServer(
            data_dir=tmp_path / "data",
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
        ).start()
        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)
                ctx = create_context(browser, viewport={"width": 1440, "height": 900})
                page = ctx.new_page()
                sign_in_via_google_oauth(page, srv.base_url, "alice", "Alice Rivera")
                create_circle_ui(page, "Live Smoke (EUR)", "EUR", "Live Amazon smoke")

                page.click("#btn-cookie-accept")
                page.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

                meta = fetch_in_composer(
                    page,
                    "https://www.amazon.es/Bialetti-Moka-Express-Cafetera-Aluminio/dp/B00004RFRU/ref=sr_1_1?th=1",
                )
                assert meta["url"] == "https://www.amazon.es/dp/B00004RFRU"
                assert meta["site_name"] == "Amazon.es"
                assert meta["name"] and "Bialetti" in meta["name"]
                ctx.close()
                browser.close()
        finally:
            srv.stop()
            oauth.stop()


if __name__ == "__main__":
    print("=== Running Deterministic URL Extractor E2E Verification ===")
    test_deterministic_url_extractor_privacy_currency_modals_and_i18n()
    if os.environ.get("RUN_LIVE_AMAZON_E2E") == "1":
        print("=== Running Opt-In Live Amazon Smoke Test ===")
        test_live_amazon_smoke_optional()
    print("\nALL DETERMINISTIC URL EXTRACTOR E2E CHECKS PASSED!")
