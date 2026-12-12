"""Offline regression for issue #22. Run after cargo build.

python3 tests/e2e/test_origins_extractor.py --proof
"""

from __future__ import annotations

import base64
import sys
import tempfile
import threading
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import Page, Route, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness
from mock_google_oauth import MockGoogleOAuthServer

PRODUCT = "/es/en/product/15360/10484/bath-body/sensory/ginger-essence/sensuous-skin-scent"
MOBILE = "https://m.origins.eu"
DESKTOP = "https://www.origins.eu"
VARIANT = "#/sku/22426"
TITLE = "Ginger Essence™ Sensuous Skin Scent"
IMAGE = DESKTOP + "/media/export/cms/products/1000x1000/origins_sku_03KK01_1000x1000_0.jpg"
FIXTURE = harness.REPO_ROOT / "tests/fixtures/origins_product.html"


class OriginsPage(BaseHTTPRequestHandler):
    """Model the mobile-to-desktop 302. A fragment is never part of the HTTP path."""

    def do_GET(self) -> None:
        if self.path == PRODUCT + "?mobile":
            self.send_response(302)
            self.send_header("Location", PRODUCT)
            self.end_headers()
        elif self.path == PRODUCT:
            data = FIXTURE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404)


def check_wish(page: Page, app: harness.RustAppServer, store: str, proof: bool) -> None:
    def replay(route: Route) -> None:
        # Only remap the store origins. Rust performs the redirect, extraction and
        # fragment handling. Never add a missing SKU to the outgoing response.
        submitted = route.request.post_data_json["url"]
        assert submitted == MOBILE + PRODUCT + VARIANT
        response = route.fetch(post_data={"url": submitted.replace(MOBILE, store).replace("#", "?mobile#")})
        assert response.ok, response.text()
        metadata = response.json()
        metadata["url"] = metadata["url"].replace(store, DESKTOP, 1)
        route.fulfill(response=response, json=metadata)

    page.route("**/api/presents/extract-url", replay)
    tracker = harness.PageErrorTracker(page, "Origins")
    harness.sign_in_via_google_oauth(page, app.base_url, "alice", "Alice Rivera")
    harness.dismiss_cookie_banner(page)
    page.click("#btn-create-group-empty, #btn-new-group")
    page.fill("#input-group-name", "Birthday wishes")
    page.select_option("#select-group-currency", "EUR")
    page.click("#btn-submit-group")
    page.wait_for_selector("#add-present-form")

    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=app.base_url)
    page.evaluate("url => navigator.clipboard.writeText(url)", MOBILE + PRODUCT + VARIANT)
    with page.expect_response("**/api/presents/extract-url") as extracted:
        page.locator("#input-present-url").press("ControlOrMeta+v")
    data = extracted.value.json()
    assert data["url"] == DESKTOP + PRODUCT + VARIANT, data
    assert data["price_cents"] == 7600 and data["currency"] == "EUR", data
    expect(page.locator("#fetch-status.fetch-status--success")).to_be_visible()
    expect(page.locator("#input-present-url")).to_have_value(data["url"])
    expect(page.locator("#input-present-name")).to_have_value(TITLE)
    expect(page.locator("#input-present-price")).to_have_value("76.00")
    expect(page.locator("#input-present-image-url")).to_have_value(IMAGE)
    description = page.input_value("#input-present-description")
    assert "Bergamot" in description and "Ginger" in description
    expect(page.locator("#preview-present-image-box .external-media-gate")).to_be_visible()
    if proof:
        page.mouse.move(0, 0)
        page.locator("#input-present-url").blur()
        page.locator("#toast-container").wait_for(state="hidden")
        composer = page.locator("#add-present-form").screenshot(animations="disabled")

    with page.expect_response("**/api/groups/*/presents") as saved:
        page.click("#btn-add-present")
    assert saved.value.status == 201, saved.value.text()
    card = page.locator("#my-wishlist-grid .present-card")
    expect(card).to_be_visible()
    app.restart()
    page.reload()
    expect(card.locator(".present-card__title")).to_have_text(TITLE)
    expect(card.locator(".present-card__desc")).to_have_text(description)
    expect(card.locator(".price-badge")).to_have_text("€76.00")
    link = card.locator(".present-card__store-link")
    expect(link).to_have_attribute("href", DESKTOP + PRODUCT + VARIANT)
    if proof:
        saved_card = card.screenshot(animations="disabled")
        saved_link = link.get_attribute("href")

    # Seed the composer from the working fixture again, then simulate an
    # unavailable retailer. This second case tests only the browser contract.
    page.fill("#input-present-url", MOBILE + PRODUCT + VARIANT)
    page.click("#btn-fetch-url")
    expect(page.locator("#input-present-price")).to_have_value("76.00")
    expect(page.locator("#input-present-image-url")).to_have_value(IMAGE)
    fallback = {
        "url": MOBILE + PRODUCT + VARIANT,
        "link_only": True,
        "name": "Ginger Essence Sensuous Skin Scent",
        "description": "Origins · SKU 22426",
        "site_name": "Origins",
        "price_cents": None,
        "currency": None,
        "image_url": None,
    }
    page.route("**/api/presents/extract-url", lambda route: route.fulfill(json=fallback), times=2)
    page.fill("#input-present-url", fallback["url"])
    page.click("#btn-fetch-url")
    expect(page.locator("#fetch-status.fetch-status--warning")).to_contain_text("from the link")
    expect(page.locator("#input-present-url")).to_have_value(fallback["url"])
    expect(page.locator("#input-present-name")).to_have_value(fallback["name"])
    expect(page.locator("#input-present-description")).to_have_value(fallback["description"])
    expect(page.locator("#input-present-price")).to_have_value("")
    expect(page.locator("#input-present-image-url")).to_have_value("")
    expect(page.locator("#preview-present-image-box .external-media-gate")).to_have_count(0)
    if proof:
        page.mouse.move(0, 0)
        page.locator("#btn-fetch-url").blur()
        warning = page.locator("#add-present-form").screenshot(animations="disabled")
    # A retry cannot claim store verification or replace the user's edits.
    page.fill("#input-present-name", "Birthday fragrance")
    page.fill("#input-present-description", "Ginger, SKU 22426")
    with page.expect_response("**/api/presents/extract-url"):
        page.click("#btn-fetch-url")
    expect(page.locator("#fetch-status.fetch-status--warning")).to_contain_text("from the link")
    expect(page.locator("#input-present-name")).to_have_value("Birthday fragrance")
    expect(page.locator("#input-present-description")).to_have_value("Ginger, SKU 22426")
    page.click("#btn-add-present")
    expect(card).to_have_count(2)
    edited = card.filter(has_text="Birthday fragrance")
    expect(edited.locator(".present-card__store-link")).to_have_attribute("href", fallback["url"])
    tracker.assert_clean()
    if proof:
        write_proofs(page, composer, saved_card, saved_link, warning)


def write_proofs(page: Page, composer: bytes, card: bytes, link: str, warning: bytes) -> None:
    def inline(png: bytes) -> str:
        return "data:image/png;base64," + base64.b64encode(png).decode()

    report = page.context.new_page()
    report.set_viewport_size({"width": 1640, "height": 800})
    style = """<!doctype html><meta charset="utf-8">
    <style>
    body {margin:0; padding:48px 60px; background:#f7f3eb; color:#272421; font:22px sans-serif}
    header,main {display:flex; justify-content:space-between; align-items:baseline}
    small {font:bold 17px sans-serif; letter-spacing:2px; color:#994023}
    h1 {font: bold 48px Georgia,serif; margin:14px 0 32px}
    h2 {font:bold 22px sans-serif; margin:0 0 16px}
    img {display:block; width:100%; border-radius:18px; box-shadow:0 5px 16px #39241212}
    footer {margin-top:32px; border-top:1px solid #d5c9b9; padding-top:24px}
    code {font-size:20px} strong {color:#8f391f}
    </style>
    """
    report.set_content(style + f"""
    <header><small>ORIGINS &nbsp; / &nbsp; ISSUE #22</small>Offline fixture replay · Chromium</header>
    <h1>{TITLE}</h1>
    <main>
      <section style="width:72%"><h2>1 &nbsp; Autofill after pasting the mobile link</h2>
      <img src="{inline(composer)}"></section>
      <section style="width:25%"><h2>2 &nbsp; Wishlist after restart</h2>
      <img src="{inline(card)}">
      <p style="font:20px/1.5 sans-serif; color:#574f45; margin:26px 4px 0">
      The image URL is filled in. The browser waits for consent before loading the product photo.</p></section>
    </main>
    <footer>Saved link &nbsp; <code>{link.removesuffix(VARIANT)}<strong>{VARIANT}</strong></code></footer>""")
    report.screenshot(path=harness.PROOFS_DIR / "origins_autofill.png", full_page=True)
    report.set_viewport_size({"width": 1272, "height": 800})
    report.set_content(style + f"""
    <header><small>ORIGINS &nbsp; / &nbsp; ISSUE #22</small>Simulated store outage · Chromium</header>
    <h1>Draft from the mobile link</h1>
    <img src="{inline(warning)}">
    <footer>Price and image fields are empty. The gray 49.99 is placeholder text.</footer>""")
    report.screenshot(path=harness.PROOFS_DIR / "origins_mocked_link_only.png", full_page=True)


def test_origins_wish() -> None:
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        store = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), OriginsPage))
        threading.Thread(target=store.serve_forever, daemon=True).start()
        stack.callback(store.shutdown)
        oauth = MockGoogleOAuthServer().start()
        stack.callback(oauth.stop)
        app = harness.RustAppServer(Path(tmp), oauth.auth_url, oauth.token_url, oauth.userinfo_url)
        stack.callback(app.stop)
        app.start()
        pw = stack.enter_context(sync_playwright())
        if Path("/usr/bin/chromium").is_file():
            browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
        else:
            browser = harness.launch_chromium(pw)
        stack.callback(browser.close)
        page = harness.create_context(browser, viewport={"width": 1440, "height": 1100}).new_page()
        check_wish(page, app, f"http://127.0.0.1:{store.server_port}", "--proof" in sys.argv)


if __name__ == "__main__":
    test_origins_wish()
    print("Origins autofill, save, persisted SKU and mocked fallback passed")
