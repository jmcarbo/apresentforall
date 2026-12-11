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


if __name__ == "__main__":
    test_webkit_dialogs()
