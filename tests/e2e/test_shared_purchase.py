#!/usr/bin/env python3
"""Exercise shared purchases in Chromium. Pass --proofs to regenerate the screenshots."""

from __future__ import annotations

import secrets
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import Locator, Page, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_all_visible_images_loaded,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer
from test_edit_wish_target import api_fetch_json, create_group_via_ui, join_group_via_ui


def capture(page: Page, element: Locator, name: str) -> None:
    assert_no_horizontal_overflow(page, name)
    assert_all_visible_images_loaded(page, name)
    if "--proofs" in sys.argv:
        page.evaluate("document.getElementById('toast-container').replaceChildren()")
        page.mouse.move(0, 0)
        page.evaluate("""async () => {
            await document.fonts.ready;
            await Promise.allSettled(document.getAnimations()
                .filter(a => Number.isFinite(a.effect?.getTiming().iterations))
                .map(a => a.finished));
        }""")
        element.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
        box = element.bounding_box()
        assert box
        page.screenshot(
            path=PROOFS_DIR / f"shared_purchase_{name}.png",
            animations="disabled",
            clip={
                "x": box["x"] - 10,
                "y": box["y"] - 10,
                "width": box["width"] + 20,
                "height": box["height"] + 20,
            },
        )


def prepare_wishes(alice: Page, group: str, store: MockStoreServer) -> dict:
    for slug, title, description, price in (
        ("ceramic-pour-over", "Ceramic pour-over set", "Cream glaze with a walnut handle.", 6800),
        ("merino-throw-blanket", "Merino wool throw", "Forest green with a cream fringe.", 9499),
        ("mechanical-keyboard", "Walnut keyboard", "Compact layout with quiet keys.", 14500),
    ):
        status, data = api_fetch_json(alice, "POST", f"{group}/presents", {
            "url": f"https://shop.example/{slug}",
            "image_url": f"{store.base_url}/images/{slug}.png",
            "name": title,
            "description": description,
            "price_cents": price,
        })
        assert status in (200, 201), data
    status, original = api_fetch_json(alice, "GET", f"{group}/my-wishlist")
    assert status == 200
    return original


def share_or_join(page: Page, action: str, wish: dict) -> None:
    card = page.locator(f'#panel-others-wishlists .present-card[data-present-id="{wish["id"]}"]')
    button = card.locator(f'[data-action="{action}"]')
    expect(button).to_be_enabled()
    box = button.bounding_box()
    assert box and min(box["width"], box["height"]) >= 44
    with page.expect_response(f'**/presents/{wish["id"]}/{action}?*') as response:
        button.press("Enter")
    assert response.value.ok
    query = parse_qs(urlsplit(response.value.url).query)
    assert query["expected_target_kind"] == [wish["target_kind"]]
    assert query["expected_target_id"] == [wish["target_id"]]
    expect(card.locator('[data-action="unclaim"]')).to_be_enabled()


def check_shopping(page: Page, share: str, *, lead: bool) -> Locator:
    page.click("#tab-my-buying")
    item = page.locator("#my-buying-list .buying-item")
    buyers = item.locator(".shared-purchase__buyer")
    expect(buyers).to_have_count(2)
    expect(buyers.first.locator(".shared-purchase__lead")).to_be_visible()
    expect(buyers.last.locator(".shared-purchase__lead")).to_have_count(0)
    for row, name, amount in ((0, "Bob Chen", "€47.50"), (1, "Carol Patel", "€47.49")):
        expect(buyers.nth(row)).to_contain_text(name)
        expect(buyers.nth(row)).to_contain_text(amount)
    expect(item.locator(".shared-purchase__share")).to_contain_text(share)
    expect(page.locator("#my-buying-stats")).to_contain_text(share)
    expect(page.locator("#budget-total-summary")).to_contain_text(share)
    expect(item.locator('[data-action="toggle-purchase"]')).to_have_count(int(lead))
    expect(item.locator('[data-action="unclaim"]')).to_be_enabled()
    return item


def exercise(alice: Page, bob: Page, carol: Page, server: RustAppServer, store: MockStoreServer) -> None:
    group_id, code = create_group_via_ui(alice, "Winter gift exchange")
    group = f"/api/groups/{group_id}"
    original = prepare_wishes(alice, group, store)
    wish = next(p for p in original["presents"] if p["name"] == "Merino wool throw")
    join_group_via_ui(bob, code)
    bob.click("#tab-others-wishlists")
    share_or_join(bob, "share", wish)

    join_group_via_ui(carol, code)
    carol.click("#tab-others-wishlists")
    card = carol.locator('#panel-others-wishlists .present-card', has_text=wish["name"])
    expect(card.locator(".shared-purchase__buyer")).to_contain_text("Bob Chen")
    expect(card.locator('[data-action="claim"]')).to_have_count(0)
    expect(card.locator(".present-card__claim-note")).to_contain_text("€47.49")
    capture(carol, carol.locator(f'[data-recipient-key="user:{wish["target_id"]}"]'), "desktop")

    carol.click("#toolbar-others-wishlists .list-toolbar__filters-btn")
    status_filter = carol.locator("#lt-facet-others-wishlists-status")
    status_filter.select_option("joinable")
    expect(carol.locator("#panel-others-wishlists .present-card")).to_have_count(1)
    expect(card).to_be_visible()
    status_filter.select_option("all")
    carol.keyboard.press("Escape")
    carol.set_viewport_size({"width": 390, "height": 844})
    share_or_join(carol, "join", wish)
    carol_item = check_shopping(carol, "€47.49", lead=False)
    capture(carol, carol_item, "mobile")
    for locale in ("es", "ca", "de", "fr", "ar", "en"):
        carol.select_option('#app-view select[data-locale-select="true"]', locale)
        expect(carol.locator("html")).to_have_attribute("lang", locale)
        expect(carol_item.locator(".shared-purchase__buyer")).to_have_count(2)
        assert_no_horizontal_overflow(carol, f"shared shopping in {locale}")

    # Both buyers can refresh their existing tab without losing their place.
    record = server.data_dir / "presents" / f"{wish['id']}.json"
    assert record.read_bytes().startswith(b"APFAPQ01")
    server.restart()
    bob.click('#panel-others-wishlists [data-action="refresh-coordination"]')
    expect(bob.locator("#panel-others-wishlists .shared-purchase__buyer")).to_have_count(2)
    bob_item = check_shopping(bob, "€47.50", lead=True)
    expect(bob_item.get_by_text("If you leave, Carol Patel takes over the purchase.")).to_be_visible()
    toggle = bob_item.locator('[data-action="toggle-purchase"]')
    toggle.click()
    expect(toggle).to_have_attribute("aria-pressed", "true")
    expect(bob_item.locator('[data-action="unclaim"]')).to_have_count(0)
    capture(bob, bob.locator("#panel-my-buying .list-region"), "purchased")
    refresh = carol.locator('#panel-my-buying [data-action="refresh-coordination"]')
    refresh.click()
    expect(carol_item).to_contain_class("buying-item--purchased")
    expect(carol_item.locator('[data-action="unclaim"], [data-action="toggle-purchase"]')).to_have_count(0)
    expect(carol.locator("#my-buying-stats")).to_contain_text("1 purchased")

    # A missing budget response must not erase the last known amounts or signal success.
    carol.route("**/my-budget", lambda route: route.fulfill(status=204), times=1)
    refresh.click()
    expect(carol.locator("#toast-container")).to_contain_text("Could not refresh your budget")
    expect(carol.locator("#budget-total-summary")).to_contain_text("€47.49")

    # The complete recipient projection, including timestamps, stays unchanged.
    status, purchased = api_fetch_json(alice, "GET", f"{group}/my-wishlist")
    assert status == 200 and purchased == original
    alice.reload()
    expect(alice.locator("#my-wishlist-grid .present-card")).to_have_count(3)
    expect(alice.locator("#my-wishlist-grid .shared-purchase")).to_have_count(0)

    # Reopen the purchase and pass the lead role to the remaining buyer.
    toggle.click()
    bob_item.locator('[data-action="unclaim"]').click()
    expect(bob_item).to_have_count(0)
    refresh.click()
    expect(carol_item.locator('[data-action="toggle-purchase"]')).to_be_enabled()
    expect(carol_item.locator(".shared-purchase__buyer")).to_have_count(1)
    expect(carol.locator("#my-buying-stats")).to_contain_text("€94.99")
    carol_item.locator('[data-action="unclaim"]').click()
    expect(carol_item).to_have_count(0)
    carol.click("#tab-others-wishlists")
    expect(card.locator('[data-action="claim"]')).to_be_enabled()
    expect(card.locator('[data-action="share"]')).to_be_enabled()


def run() -> None:
    with tempfile.TemporaryDirectory(prefix="apfa_shared_purchase_") as tmp, sync_playwright() as pw:
        browser = launch_chromium(pw)
        oauth = MockGoogleOAuthServer().start()
        store = MockStoreServer().start()
        server = RustAppServer(
            Path(tmp), oauth.auth_url, oauth.token_url, oauth.userinfo_url,
            extra_env={
                "PQ_ENCRYPTION_MODE": "pq-hybrid-strict",
                "PQ_MASTER_KEY": secrets.token_urlsafe(32),
            },
        )
        try:
            server.start()
            pages = [create_context(browser).new_page() for _ in range(3)]
            trackers = []
            for page, (key, name) in zip(pages, (
                ("alice", "Alice Rivera"), ("bob", "Bob Chen"), ("carol", "Carol Patel"),
            )):
                trackers.append(PageErrorTracker(page, key))
                sign_in_via_google_oauth(page, server.base_url, key, name)
                dismiss_cookie_banner(page, accept=True)
            exercise(*pages, server, store)
            for tracker in trackers:
                tracker.assert_clean()
        finally:
            browser.close()
            server.stop()
            oauth.stop()
            store.stop()


if __name__ == "__main__":
    run()
    print("PASS: group buying, private shares, purchase tracking and lead handoff")
