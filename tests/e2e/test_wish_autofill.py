"""Offline Chromium replay. Run after cargo build, optionally with --proofs."""

from __future__ import annotations

import base64
import sys
import tempfile
import threading
from contextlib import ExitStack
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import Locator, Page, Route, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness
from mock_google_oauth import MockGoogleOAuthServer

SHOP = "https://paper.example"
PRODUCT = SHOP + "/products/gift-wrap?variant=42"
DENIED = SHOP + "/gifts/watercolor-gift-boxes-l12345678?pelement=89"
PHOTO = "https://images.example/wrap.png?width=1200&sig=a%2Bb"
SHARED = "https://images.example/boxes.png?size=large&v=2"
ASSET = harness.STATIC_DIR / "assets/hero-gifts.png"
LOOKUP = "**/api/presents/extract-url"
HTML = """<!doctype html>
<meta property="og:image" content="https://images.example/default.png">
<script type="application/ld+json">
{"@graph":[
 {"@type":"Product","url":"/products/other","name":"Unrelated"},
 {"@type":"ProductGroup","name":"Gift wrap","hasVariant":[
   {"@type":"Product","url":"?variant=41","image":"/wrong.png","offers":{"price":9}},
   {"@type":"Product","url":"?variant=42","name":"Watercolor gift wrap set",
    "description":"Six sheets of illustrated paper with matching ribbon and gift tags.",
    "image":["/placeholder.png",{"@id":"#photo"}],
    "offers":{"price":"24.50","priceCurrency":"EUR"}}]},
 {"@id":"#photo","@type":"ImageObject","contentUrl":"%s"}
]}
</script>""" % PHOTO


class Store(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == DENIED.removeprefix(SHOP):
            self.send_error(403)
        elif self.path == PRODUCT.removeprefix(SHOP):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML.encode())
        else:
            self.send_error(404)


def loaded(image: Locator, url: str) -> None:
    expect(image).to_have_attribute("src", url)
    image.scroll_into_view_if_needed()
    image.evaluate("img => img.decode()")
    assert image.evaluate("img => img.naturalWidth > 300 && img.naturalHeight > 300")


def transfer(field: Locator, plain: str, markup: str, uri: str = "") -> None:
    field.evaluate("""(field, [plain, html, uri]) => {
        const data = new DataTransfer();
        data.setData('text/plain', plain);
        data.setData('text/html', html);
        if (uri) data.setData('text/uri-list', uri);
        field.dispatchEvent(new ClipboardEvent('paste', {
            bubbles: true, cancelable: true, clipboardData: data
        }));
    }""", [plain, markup, uri])


def check_wishes(page: Page, app: harness.RustAppServer, store: str, proofs: bool) -> None:
    tracker = harness.PageErrorTracker(page, "Wish autofill")
    requests = []
    images = []

    def replay(route: Route) -> None:
        # Only remap the fixture host. The server sees real HTML or a real
        # denial. No title, price or photo is supplied by the test adapter.
        submitted = route.request.post_data_json["url"]
        requests.append(submitted)
        assert submitted in (PRODUCT, DENIED), submitted
        response = route.fetch(post_data={"url": submitted.replace(SHOP, store, 1)})
        assert response.ok, response.text()
        data = response.json()
        assert data["url"].replace(store, SHOP, 1) == submitted
        data["url"] = submitted
        for key in ("description", "site_name"):
            data[key] = data[key].replace("127.0.0.1", "paper.example")
        route.fulfill(response=response, json=data)

    def serve_image(route: Route) -> None:
        images.append((route.request.url, route.request.headers.get("referer")))
        route.fulfill(path=ASSET)

    page.route(LOOKUP, replay)
    page.route("https://**/*", serve_image)
    harness.sign_in_via_google_oauth(page, app.base_url, "alice", "Alice Rivera")
    page.click("#btn-create-group-empty, #btn-new-group")
    page.fill("#input-group-name", "Birthday wishes")
    page.select_option("#select-group-currency", "EUR")
    page.click("#btn-submit-group")
    page.wait_for_selector("#add-present-form")

    link = page.locator("#input-present-url")
    photo = page.locator("#input-present-image-url")
    name = page.locator("#input-present-name")
    price = page.locator("#input-present-price")
    preview = page.locator("#preview-present-image-box img")
    warning = page.locator("#fetch-status.fetch-status--warning")
    markup = f'<a href="{DENIED}"><img src="{escape(SHARED)}" alt="Boxes"></a>'

    # A standalone web image can be pasted before its product link.
    # Neither a photo URL nor a malformed URI list is a product lookup.
    transfer(link, "", f'<img data-lazy-src="{escape(SHARED.removeprefix("https:"))}">')
    expect(photo).to_have_value(SHARED)
    expect(link).to_have_value("")
    expect(warning).to_contain_text("Paste the product link")
    page.click("#btn-reset-present-form")
    # A lazy store image may carry only responsive candidates. Retain the
    # original CDN transform and signature, never the spacer or private host.
    responsive = "https://images.example/w_900,h_900/wrap.jpg?sig=p%2Bq&v=1"
    transfer(link, "", f"""<img src="https://images.example/blank.gif"
        data-srcset="https://images.example/small.jpg 200w, {escape(responsive)} 900w,
        https://127.0.0.1/large.jpg 2000w, https://images.example/placeholder.jpg 2400w">""")
    expect(photo).to_have_value(responsive)
    expect(link).to_have_value("")
    assert not requests and not images
    page.click("#btn-reset-present-form")
    transfer(link, "", "", PRODUCT + " Personal note")
    transfer(link, "", f'<img width="1" src="{escape(SHARED)}">', SHARED)
    expect(link).to_have_value("")
    expect(photo).to_have_value("")

    # Detached HTML must never send a request, even with active content.
    hostile = markup + """<iframe src="https://leak.example/frame"></iframe>
        <style>@import url(https://leak.example/style)</style><script>window.pasted=true</script>"""
    with page.expect_response(LOOKUP) as denied:
        transfer(link, "", hostile, SHARED)
    assert denied.value.json()["link_only"] and not denied.value.json()["image_url"]
    expect(photo).to_have_value(SHARED)
    expect(warning).to_contain_text("photo you shared")
    expect(page.locator("#preview-present-image-box .external-media-gate")).to_be_visible()
    assert requests == [DENIED] and not images and not page.evaluate("window.pasted")

    # Real clipboard, including text that must not be sent to the shop.
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=app.base_url)
    page.evaluate("s => navigator.clipboard.writeText(s)", PRODUCT + "\nPersonal note")
    with page.expect_response(LOOKUP) as fetched:
        link.press("ControlOrMeta+v")
    assert fetched.value.json()["image_url"] == PHOTO
    expect(name).to_have_value("Watercolor gift wrap set")
    expect(price).to_have_value("24.50")
    expect(photo).to_have_value(PHOTO)
    expect(page.locator("#preview-present-image-box .external-media-gate")).to_be_visible()
    assert not images

    page.click("#btn-cookie-customize")
    page.check("#toggle-consent-external-media")
    page.click("#btn-cookie-prefs-save")
    page.locator("#modal-cookie-prefs").wait_for(state="hidden")
    loaded(preview, PHOTO)
    if proofs:
        filled = composer_capture(page)
    save(page, PRODUCT, PHOTO)

    # Native Chromium drag supplies a URL in uri-list and a bare img in HTML.
    page.locator(".composer-card__header").evaluate("""(header, [product, photo]) => {
        const a = document.createElement('a');
        a.href = product;
        const img = document.createElement('img');
        img.referrerPolicy = 'no-referrer';
        img.width = 90;
        img.src = photo;
        a.id = 'fixture-link';
        a.append(img);
        header.append(a);
    }""", [DENIED, SHARED])
    source = page.locator("#fixture-link img")
    loaded(source, SHARED)
    with page.expect_response(LOOKUP):
        source.drag_to(link)
    page.locator("#fixture-link").evaluate("a => a.remove()")
    expect(name).to_have_value("Watercolor Gift Boxes")
    expect(price).to_have_value("")
    expect(warning).to_contain_text("photo you shared")
    expect(photo).to_have_value(SHARED)
    loaded(preview, SHARED)
    if proofs:
        recovered = composer_capture(page)
    save(page, DENIED, SHARED)
    app.restart()
    page.reload()
    page.set_viewport_size({"width": 390, "height": 844})
    cards = page.locator("#my-wishlist-grid .present-card")
    expect(cards).to_have_count(2)
    for title, product, image in [
        ("Watercolor gift wrap set", PRODUCT, PHOTO), ("Watercolor Gift Boxes", DENIED, SHARED)
    ]:
        card = cards.filter(has_text=title)
        expect(card.locator(".present-card__store-link")).to_have_attribute("href", product)
        loaded(card.locator(".present-card__img"), image)
        if product == PRODUCT:
            expect(card.locator(".price-badge")).to_have_text("€24.50")
        else:
            expect(card.locator(".price-badge")).to_have_count(0)
        if proofs:
            write_proof(page, filled if product == PRODUCT else recovered, card, product == DENIED)
    harness.assert_no_horizontal_overflow(page, "saved wishes")
    assert all(url in (PHOTO, SHARED) and not referrer for url, referrer in images), images

    # Existing fields in Edit are user data. A retry must keep them.
    cards.filter(has_text="Watercolor Gift Boxes").locator('[data-action="edit-present"]').first.click()
    with page.expect_response(LOOKUP):
        transfer(page.locator("#edit-present-url"), PRODUCT, markup)
    expect(page.locator("#edit-present-name")).to_have_value("Watercolor Gift Boxes")
    expect(page.locator("#edit-present-image-url")).to_have_value(SHARED)
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 1440, "height": 1100})

    # An untrusted anchor cannot override a visible link. Tiny images,
    # credentials and private hosts are never copied into the wish.
    for bad in [markup.replace(DENIED, PRODUCT), markup.replace("<img", '<img width="1px"'),
                markup.replace("<img", '<img style="display:none"'),
                markup.replace("images.example", "localhost.local.."),
                markup.replace("images.example", "user:pass@images.example")]:
        page.click("#btn-reset-present-form")
        with page.expect_response(LOOKUP):
            transfer(link, DENIED, bad)
        expect(warning).to_contain_text("from the link")
        expect(photo).to_have_value("")
    # Pasting a zoomed image alone must not replace the product link.
    transfer(link, SHARED, markup.replace(DENIED, SHARED), SHARED)
    expect(link).to_have_value(DENIED)
    expect(photo).to_have_value(SHARED)
    photo.fill("")
    transfer(photo, "", markup)
    expect(photo).to_have_value(SHARED)
    name.fill("My own title")
    with page.expect_response(LOOKUP):
        transfer(link, PRODUCT, markup)
    expect(price).to_have_value("24.50")
    expect(name).to_have_value("My own title")
    expect(photo).to_have_value(SHARED)
    link.fill(DENIED)
    expect(price).to_have_value("")
    expect(page.locator("#input-present-description")).to_have_value("")
    expect(photo).to_have_value(SHARED)

    # An invalid early save must not cancel the pending lookup. A supplied
    # photo is immediately available, and subsequent manual clears win.
    page.click("#btn-reset-present-form")
    pending = []
    page.route(LOOKUP, lambda route: pending.append(route), times=1)
    with page.expect_request(LOOKUP):
        transfer(link, DENIED, markup)
    expect(photo).to_have_value(SHARED)
    page.click("#btn-add-present")
    name.fill("Temporary name")
    name.fill("")
    photo.fill("")
    replay(pending.pop())
    expect(warning).to_contain_text("from the link")
    expect(name).to_have_value("")
    expect(photo).to_have_value("")
    assert "l12345678" in page.input_value("#input-present-description")

    # An initial shared image is superseded by a selected variant. A
    # temporary lookup failure must never revert it to the shared default.
    page.click("#btn-reset-present-form")
    with page.expect_response(LOOKUP):
        transfer(link, PRODUCT, markup.replace(DENIED, PRODUCT))
    expect(photo).to_have_value(PHOTO)
    tracker.assert_clean()
    page.route(LOOKUP, lambda r: r.fulfill(status=502, json={"error": "scrape_timeout"}), times=1)
    with page.expect_response(LOOKUP) as failure:
        page.click("#btn-fetch-url")
    assert failure.value.status == 502
    expect(page.locator("#fetch-status.fetch-status--error")).to_be_visible()
    expect(photo).to_have_value(PHOTO)
    if tracker.console_errors and "status of 502" in tracker.console_errors[0]:
        tracker.console_errors.pop(0)
    with page.expect_response(LOOKUP):
        page.click("#btn-fetch-url")
    expect(page.locator("#fetch-status.fetch-status--success")).to_be_visible()
    # A dated fallback on a subsequent retry cannot downgrade live details.
    page.route(LOOKUP, lambda r: r.fulfill(json={
        "url": PRODUCT, "catalog_date": "2026-03-03", "name": "Older title",
        "price_cents": 1200, "currency": "EUR", "image_url": SHARED,
    }), times=1)
    with page.expect_response(LOOKUP):
        page.click("#btn-fetch-url")
    expect(page.locator("#fetch-status")).to_contain_text("2026")
    expect(name).to_have_value("Watercolor gift wrap set")
    expect(price).to_have_value("24.50")
    expect(photo).to_have_value(PHOTO)
    link.fill(DENIED)
    expect(photo).to_have_value("")
    expect(name).to_have_value("")
    check_catalog_edit(page, app)
    assert all(url in (PHOTO, SHARED) and not referrer for url, referrer in images), images
    tracker.assert_clean()


def check_catalog_edit(page: Page, app: harness.RustAppServer) -> None:
    # The Rust timeout test covers both merchant URLs. Replay the dated
    # response here so a new calendar day cannot change the UI assertions.
    shared = DENIED + "&utm_medium=app"
    lookups = []

    def dated(route: Route) -> None:
        lookups.append(route.request.post_data_json["url"])
        route.fulfill(json={
            "url": DENIED, "catalog_date": "2026-03-03", "image_url": SHARED,
            "name": "Paper boxes", "description": "Set of three",
            "price_cents": 1495, "currency": "EUR",
        })

    page.route(LOOKUP, dated)
    page.click("#btn-reset-present-form")
    page.select_option("#lang-select-app", "ca")
    expect(page.locator("html")).to_have_attribute("lang", "ca")
    page.fill("#input-present-url", shared)
    page.fill("#input-present-name", "Caixes de paper")
    page.fill("#input-present-description", "Les blaves")
    with page.expect_response("**/api/groups/*/presents") as created:
        page.click("#btn-add-present")
    assert created.value.status == 201

    page.set_viewport_size({"width": 390, "height": 844})
    card = page.locator("#my-wishlist-grid .present-card").filter(has_text="Caixes de paper")
    card.locator('[data-action="edit-present"]').first.click()
    link = page.locator("#edit-present-url")
    expect(link).to_have_value(shared)
    link.press("Tab")
    assert not lookups
    with page.expect_response(LOOKUP):
        transfer(link, shared, "")
    status = page.locator("#edit-fetch-status")
    expect(status).to_contain_text("catàleg")
    expect(status).to_contain_text("foto")
    expect(status).to_contain_text("2026")
    expect(link).to_have_value(DENIED)
    transfer(link, shared, "")
    expect(link).to_have_value(DENIED)
    expect(page.locator("#edit-present-name")).to_have_value("Caixes de paper")
    expect(page.locator("#edit-present-description")).to_have_value("Les blaves")
    expect(page.locator("#input-edit-price")).to_have_value("14.95")
    expect(page.locator("#edit-present-image-url")).to_have_value(SHARED)
    loaded(page.locator("#preview-edit-image-box img"), SHARED)

    with page.expect_response(lambda r: r.request.method == "PUT" and "/presents/" in r.url) as edit:
        page.click("#btn-save-present")
    assert edit.value.ok, edit.value.text()
    expect(page.locator("#modal-edit-present[open]")).to_have_count(0)
    app.restart()
    page.reload()
    expect(card.locator(".present-card__store-link")).to_have_attribute("href", DENIED)
    # This profile consented only to external media, not saved preferences.
    page.select_option("#lang-select-app", "ca")
    expect(card.locator(".present-card__desc")).to_have_text("Les blaves")
    expect(card.locator(".price-badge")).to_contain_text("14,95")
    loaded(card.locator(".present-card__img"), SHARED)
    assert lookups == [shared]


def save(page: Page, product: str, photo: str) -> None:
    with page.expect_response("**/api/groups/*/presents") as created:
        page.click("#btn-add-present")
    assert created.value.status == 201, created.value.text()
    data = created.value.request.post_data_json
    assert (data["url"], data["image_url"]) == (product, photo)
    expect(page.locator("#input-present-url")).to_have_value("")


def composer_capture(page: Page) -> bytes:
    page.mouse.move(0, 0)
    page.locator("#input-present-url").blur()
    page.locator("#toast-container").wait_for(state="hidden")
    return page.locator("#add-present-form").screenshot(animations="disabled")


def write_proof(page: Page, form: bytes, card: Locator, shared: bool) -> None:
    def data(png: bytes) -> str:
        return "data:image/png;base64," + base64.b64encode(png).decode()

    saved = card.screenshot(animations="disabled")
    title = "Photo recovery when a store blocks access" if shared else "The selected variant’s photo"
    action = "Drag a linked product photo" if shared else "Paste the product URL"
    note = ("The store returned HTTP 403. The link supplied the name and reference. "
            "The shopper supplied the image. No price was inferred." if shared else
            "The store offered two variants. The photo and €24.50 price belong to the selected variant. "
            "The browser loaded the photo after consent.")
    report = page.context.new_page()
    report.set_viewport_size({"width": 1600, "height": 800})
    report.set_content(f"""<!doctype html><meta charset="utf-8"><style>
    body {{margin:0;padding:48px 56px;background:#f7f3eb;color:#272421;font:21px/1.45 sans-serif}}
    header,main {{display:flex;justify-content:space-between;align-items:baseline}}
    small {{font:bold 17px sans-serif;letter-spacing:2px;color:#903d27}}
    h1 {{font:bold 48px Georgia,serif;margin:12px 0 32px}}
    h2 {{font:bold 22px sans-serif;margin:0 0 18px}}
    img {{display:block;width:100%;border-radius:16px;box-shadow:0 6px 15px #39241214}}
    p {{margin:28px 4px 0;color:#544a40}}</style>
    <header><small>WISH AUTOFILL &nbsp; / &nbsp; CHROMIUM</small>Offline fixture · Local Rust server</header>
    <h1>{title}</h1>
    <main><section style="width:72%"><h2>1 &nbsp; {action}</h2><img src="{data(form)}"></section>
    <section style="width:25%"><h2>2 &nbsp; After a server restart</h2>
    <img src="{data(saved)}"><p>{note}</p></section></main>""")
    filename = "wish_photo_recovery.png" if shared else "wish_autofill.png"
    report.screenshot(path=harness.PROOFS_DIR / filename, full_page=True)
    report.close()


def test_wish_autofill() -> None:
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        store = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Store))
        threading.Thread(target=store.serve_forever, daemon=True).start()
        stack.callback(store.shutdown)
        oauth = MockGoogleOAuthServer().start()
        stack.callback(oauth.stop)
        app = harness.RustAppServer(Path(tmp), oauth.auth_url, oauth.token_url, oauth.userinfo_url)
        stack.callback(app.stop)
        app.start()
        browser = harness.launch_chromium(stack.enter_context(sync_playwright()))
        stack.callback(browser.close)
        page = harness.create_context(browser, viewport={"width": 1440, "height": 1100}).new_page()
        check_wishes(page, app, f"http://127.0.0.1:{store.server_port}", "--proofs" in sys.argv)


if __name__ == "__main__":
    test_wish_autofill()
    print("Wish autofill, image consent, drag and drop, manual edits and restart passed")
