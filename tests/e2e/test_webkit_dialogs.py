"""Mobile dialog regression. Playwright 1.59 ships the affected WebKit 26.4."""

import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

import harness
from mock_google_oauth import MockGoogleOAuthServer


def check_dialog(page: Page, name: str, field: str) -> None:
    dialog = page.locator(f"#modal-{name}-group[open]")
    expect(dialog.locator(field)).to_be_focused()
    if "--proofs" in sys.argv:
        harness.take_clean_screenshot(
            page, harness.PROOFS_DIR / f"webkit_{name}.png", full_page=False
        )

    # A two-pixel border passes to_be_visible(). Check the controls before
    # Playwright has a chance to scroll them into view for an action.
    for selector in (".modal__close", field, "button[type=submit]"):
        control = dialog.locator(selector)
        expect(control).to_be_in_viewport(ratio=0.99)
        assert control.evaluate("""el => {
            const r = el.getBoundingClientRect();
            return el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
        }"""), f"{name}: {selector} is covered"


def check_wish_dialog(page: Page, fetch: str) -> None:
    page.tap(fetch)
    dialog = page.locator("dialog[open]")
    status = dialog.locator(".fetch-status--warning")
    expect(status).to_be_visible()
    # The body normally scrolls. A short landscape viewport scrolls the entire form.
    for width, height, scroll_area in [
        (660, 765, ".modal__body"),
        (390, 844, ".modal__body"),
        (568, 240, "form"),
    ]:
        page.set_viewport_size({"width": width, "height": height})
        # A visible callout can shrink to 24px while its text spills onto the name label.
        assert status.evaluate("""el => {
            const text = el.querySelector('span');
            const message = text.getBoundingClientRect();
            const box = el.getBoundingClientRect();
            const label = el.closest('form').querySelector('label[for$="present-name"]');
            return message.height > parseFloat(getComputedStyle(text).lineHeight)
                && message.bottom <= box.bottom
                && box.bottom < label.getBoundingClientRect().top;
        }"""), f"{fetch} at {width}×{height}: wrapped message clipped or overlapping"
        scroller = dialog.locator(scroll_area)
        expect(scroller).to_have_css("overflow-y", "auto")
        assert scroller.evaluate("el => el.scrollHeight > el.clientHeight")
        image = dialog.locator('input[name="image_url"]')
        image.tap()
        expect(image).to_be_in_viewport(ratio=0.99)
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)


def test_webkit_dialogs() -> None:
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        oauth = MockGoogleOAuthServer().start()
        stack.callback(oauth.stop)
        app = harness.RustAppServer(Path(tmp), oauth.auth_url, oauth.token_url, oauth.userinfo_url)
        stack.callback(app.stop)
        app.start()
        pw = stack.enter_context(sync_playwright())
        browser = pw.webkit.launch()
        stack.callback(browser.close)
        page = browser.new_page(
            viewport={"width": 370, "height": 660},
            device_scale_factor=2,
            is_mobile=True,
            has_touch=True,
            locale="es-ES",
        )
        harness.sign_in_via_google_oauth(page, app.base_url, "alice", "Alice Rivera")
        harness.dismiss_cookie_banner(page)
        page.select_option("#lang-select-app", "es")
        expect(page.locator("html")).to_have_attribute("lang", "es")

        page.tap("#btn-new-group")
        check_dialog(page, "create", "#input-group-name")
        page.tap("#modal-create-group .modal__close")
        page.tap("#btn-join-group")
        check_dialog(page, "join", "#input-invite-code")
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)

        page.tap("#btn-empty-create-group")
        page.fill("#input-group-name", "Familia")
        page.set_viewport_size({"width": 568, "height": 240})
        # Playwright can scroll even overflow:hidden elements during tap().
        # Ensure a user can actually scroll the form to its lower fields.
        form = page.locator("#form-create-group")
        expect(form).to_have_css("overflow-y", "auto")
        assert form.evaluate("el => el.scrollHeight > el.clientHeight")
        page.tap("#input-group-desc")
        page.fill("#input-group-desc", "Regalos")
        expect(page.locator("#input-group-desc")).to_be_in_viewport(ratio=0.99)
        page.tap("#btn-submit-group")
        expect(page.locator("#active-group-name")).to_have_text("Familia")
        expect(page.locator("#active-group-desc")).to_have_text("Regalos")

        # Loading the preview moves focus to a field near the end of a long form.
        page.tap("#tab-people-families")
        page.tap("#btn-open-delete-group")
        confirm = page.locator("#input-delete-group-confirm")
        expect(confirm).to_be_focused()
        expect(confirm).to_be_in_viewport(ratio=0.99)
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)

        # Replay an unavailable store so both dialogs render the long Catalan warning.
        page.set_viewport_size({"width": 660, "height": 765})
        page.select_option("#lang-select-app", "ca")
        expect(page.locator("html")).to_have_attribute("lang", "ca")
        draft = {
            "url": "https://shop.example/gifts/blue-glass-kettle-123456",
            "link_only": True,
            "name": "Tetera de vidre blau",
            "description": "shop.example · 123456",
        }
        page.route("**/api/presents/extract-url", lambda route: route.fulfill(json=draft))
        page.tap("#tab-my-wishlist")
        page.fill("#input-present-url", draft["url"])
        page.tap("#btn-fetch-url")
        expect(page.locator("#fetch-status.fetch-status--warning")).to_be_visible()
        page.tap("#btn-add-present")
        page.locator('#my-wishlist-grid [data-action="edit-present"]').first.tap()
        check_wish_dialog(page, "#btn-edit-fetch-url")

        page.set_viewport_size({"width": 660, "height": 765})
        page.tap("#tab-people-families")
        page.tap("#btn-add-managed-person")
        page.fill("#input-person-name", "Laia")
        page.tap("#btn-save-person")
        page.locator('#people-list [data-action="add-for-target"]').first.tap()
        page.fill("#input-target-present-url", draft["url"])
        check_wish_dialog(page, "#btn-target-fetch-url")


if __name__ == "__main__":
    test_webkit_dialogs()
