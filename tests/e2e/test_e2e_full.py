"""
Comprehensive Playwright E2E Test Suite for "A Present For All" (v1 + v2 Features).

Exercises the REAL compiled Rust server against:
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (mock_google_oauth.py)
  - Local Boutique Product Store Server (mock_store_server.py) with JSON-LD & OpenGraph EUR prices
  - Real plain-file JSON persistence on disk (users, groups, presents, sessions, budgets)
    including full Rust server process restart
  - Three independent user browser contexts (Alice Rivera, Bob Chen, Carol Patel)
  - Full v2 capabilities:
      * Gift Prices + URL Price Auto-Extraction (+ graceful unpriced handling)
      * People & Families: Subgroups as units, Non-Login Children (no email required),
        Non-Login Relatives & Signed-In Members with Optional Contact Emails
      * Gifts for Children & Shared Subgroup Gifts + Generalized Subgroup Surprise Shield
      * Private Total & Per-Subgroup Budgets (On Track / Over Budget + Buyer Privacy)
      * Responsive 4-tab Desktop (1440x900) & Mobile (390x844) + Keyboard A11y + Zero Errors

Run directly:
  python3 tests/e2e/test_e2e_full.py
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_all_visible_images_loaded,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
    take_clean_screenshot,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer
from test_shared_purchase import run as run_shared_purchase

CSRF_HEADERS = {"X-Requested-With": "fetch"}

FORBIDDEN_BLIND_KEYS = {
    "claimed_by",
    "claimed_by_id",
    "claimed_by_name",
    "claimed_by_me",
    "is_claimed",
    "purchased",
    "claimed_at",
    "shared_purchase",
    "co_buyers",
}


def find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    """Recursively scan a decoded JSON structure for any forbidden buyer/claim keys."""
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


def accept_cookies_if_shown(page: Page) -> None:
    """Explicitly opt into preferences & external store previews for legacy image/storage checks."""
    banner = page.locator("#cookie-banner")
    if banner.is_visible():
        with page.expect_response(
            lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
            timeout=10000,
        ):
            page.click("#btn-cookie-accept")
        banner.wait_for(state="hidden", timeout=10000)


def check_size_reselection(page: Page, origin: str) -> None:
    """Replay link-only responses to test pasting a previously used size again."""
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=origin)
    field = page.locator("#input-present-url")
    for size in ("M", "L", "M"):
        url = f"https://www.asics.com/es/en-es/asics-core-jacket/p/2012D180-001.html?size={size}"
        draft = {
            "url": url,
            "link_only": True,
            "name": "ASICS Core Jacket",
            "description": f"Size {size} · ASICS 2012D180-001",
        }
        page.route("**/api/presents/extract-url", lambda route: route.fulfill(json=draft), times=1)
        page.evaluate("url => navigator.clipboard.writeText(url)", url)
        with page.expect_response("**/api/presents/extract-url", timeout=5000) as response:
            field.press("ControlOrMeta+v")
        assert response.value.request.post_data_json["url"] == url
        expect(field).to_have_value(url)
        expect(page.locator("#input-present-description")).to_have_value(draft["description"])
        expect(page.locator("#fetch-status.fetch-status--warning")).to_be_visible()


def fetch_and_add_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expect_image: bool = True,
    expected_price: str | None = None,
) -> None:
    """Paste a URL, click Fetch Details, verify auto-populated metadata (+ price), and submit."""
    page.fill("#input-present-url", product_url)
    page.click("#btn-fetch-url")

    page.wait_for_function(
        """(expected) => {
            const el = document.getElementById('input-present-name');
            return el && el.value.trim() === expected;
        }""",
        arg=expected_name,
        timeout=10000,
    )

    desc_val = page.input_value("#input-present-description").strip()
    assert len(desc_val) >= 20, f"Expected auto-extracted description, got: {desc_val!r}"

    price_val = page.input_value("#input-present-price").strip()
    if expected_price is not None:
        assert price_val == expected_price, (
            f"Expected auto-extracted price {expected_price!r} in #input-present-price, got {price_val!r}"
        )
    else:
        assert price_val == "", (
            f"Expected empty #input-present-price for unpriced product, got {price_val!r}"
        )

    if expect_image:
        img_url_val = page.input_value("#input-present-image-url").strip()
        assert img_url_val.startswith("http://"), f"Expected auto-extracted image URL, got {img_url_val!r}"
        preview_img = page.locator("#preview-present-image-box img")
        preview_img.wait_for(state="visible", timeout=10000)
        page.wait_for_function(
            """() => {
                const img = document.querySelector('#preview-present-image-box img');
                return img && img.complete && img.naturalWidth > 0;
            }""",
            timeout=10000,
        )

    page.click("#btn-add-present")
    page.locator(f'#my-wishlist-grid .present-card__title:has-text("{expected_name}")').wait_for(
        state="visible", timeout=10000
    )


def fetch_and_submit_target_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expected_price: str | None = None,
) -> None:
    """Auto-extract product metadata inside #modal-add-target-present and submit."""
    page.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
    page.fill("#input-target-present-url", product_url)
    page.click("#btn-target-fetch-url")
    page.wait_for_function(
        """(expected) => {
            const el = document.getElementById('input-target-present-name');
            return el && el.value.trim() === expected;
        }""",
        arg=expected_name,
        timeout=10000,
    )
    if expected_price is not None:
        price_val = page.input_value("#input-target-present-price").strip()
        assert price_val == expected_price, (
            f"Expected auto-extracted price {expected_price!r} in target modal, got {price_val!r}"
        )
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)


def run_e2e_suite() -> dict[str, Any]:
    shots_dir = PROOFS_DIR / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, Any] = {"checks": [], "screenshots": [], "data_files": {}}

    def record_pass(name: str, detail: str = "") -> None:
        results["checks"].append({"name": name, "status": "PASS", "detail": detail})
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""), flush=True)

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    tmp_dir = tempfile.TemporaryDirectory(prefix="apresentforall-e2e-")
    data_dir = Path(tmp_dir.name)
    rust_server = RustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
    ).start()

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # ------------------------------------------------------------------
            # 1. Unauthenticated Landing Page + Clean Footer (Desktop)
            # ------------------------------------------------------------------
            ctx_alice = create_context(browser, {"width": 1440, "height": 900})
            page_alice = ctx_alice.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-desktop")

            page_alice.goto(rust_server.base_url, wait_until="networkidle")
            page_alice.wait_for_selector("#auth-view", state="visible", timeout=10000)
            page_alice.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
            page_alice.wait_for_function(
                """() => {
                    const img = document.getElementById('hero-gifts-img');
                    return img && !img.hidden && img.complete && img.naturalWidth > 0;
                }""",
                timeout=10000,
            )
            assert page_alice.locator("#btn-deploy-fly").count() == 0, (
                "#btn-deploy-fly must be removed from the landing UI"
            )
            assert page_alice.locator("#modal-deploy-fly").count() == 0, (
                "#modal-deploy-fly must be removed from the DOM"
            )
            assert page_alice.locator(".auth-footer__inner").count() == 0, (
                ".auth-footer__inner must be removed from the DOM"
            )
            desktop_footer_links = page_alice.locator("footer.auth-footer .legal-footer__link")
            assert desktop_footer_links.count() >= 5, "Expected legal links in clean .auth-footer"
            footer_tops = []
            for idx in range(desktop_footer_links.count()):
                box = desktop_footer_links.nth(idx).bounding_box()
                assert box is not None and box["height"] >= 44, (
                    f"Expected desktop legal footer link #{idx} height >= 44px, got {box}"
                )
                footer_tops.append(box["y"])
            assert max(footer_tops) - min(footer_tops) <= 4, (
                f"Expected desktop .auth-footer legal links on a single row, got y={footer_tops}"
            )
            assert_no_horizontal_overflow(page_alice, "landing-desktop")
            assert_all_visible_images_loaded(page_alice, "landing-desktop")
            err_alice.assert_clean()

            shot_landing = shots_dir / "01_desktop_landing.png"
            take_clean_screenshot(page_alice, shot_landing, full_page=True)
            results["screenshots"].append(str(shot_landing))

            # Backend /api/deploy/fly-info endpoint stays backwards-compatible and never leaks OAuth secrets
            fly_info_resp = page_alice.request.get(f"{rust_server.base_url}/api/deploy/fly-info")
            assert fly_info_resp.status == 200, f"Unexpected /api/deploy/fly-info status: {fly_info_resp.status}"
            fly_info_raw = fly_info_resp.text()
            for secret_val in (rust_server.client_id, rust_server.client_secret):
                assert secret_val not in fly_info_raw, (
                    f"SECURITY VIOLATION! Test secret leaked in /api/deploy/fly-info: {secret_val!r}"
                )

            record_pass(
                "1. Unauthenticated Landing Page + Clean Footer (Desktop)",
                f"Hero illustration loaded, Fly.io UI removed, {desktop_footer_links.count()} single-row legal links >=44px, /api/deploy/fly-info clean, 0 errors",
            )

            # ------------------------------------------------------------------
            # 2. Alice signs in via real Google OAuth2 + PKCE S256
            # ------------------------------------------------------------------
            page_alice.click("#btn-google-signin")
            page_alice.wait_for_selector('[data-testid="oauth-user-alice"]', state="visible", timeout=10000)
            shot_oauth = shots_dir / "02_desktop_google_oauth_chooser.png"
            take_clean_screenshot(page_alice, shot_oauth, full_page=True)
            results["screenshots"].append(str(shot_oauth))

            page_alice.click('[data-testid="oauth-user-alice"]')
            page_alice.wait_for_selector("#app-view", state="visible", timeout=10000)
            page_alice.wait_for_function(
                """() => document.getElementById('user-profile-name')?.textContent?.trim() === 'Alice Rivera'""",
                timeout=10000,
            )
            assert oauth_server.state.stats["pkce_verified"] == 1
            accept_cookies_if_shown(page_alice)
            record_pass(
                "2. Alice Google OAuth2 + PKCE Sign-In",
                f"Signed in as Alice Rivera; PKCE S256 verified ({oauth_server.state.stats['pkce_verified']}x)",
            )

            # ------------------------------------------------------------------
            # 3. Group Creation ("Winter Holiday Circle", EUR Currency)
            # ------------------------------------------------------------------
            page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_alice.click("#btn-empty-create-group")
            page_alice.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
            group_desc_text = "Annual family & friends gift exchange"
            page_alice.fill("#input-group-name", "Winter Holiday Circle")
            page_alice.select_option("#select-group-currency", "EUR")
            page_alice.fill("#input-group-desc", group_desc_text)

            shot_create_modal = shots_dir / "03_desktop_create_group_modal.png"
            take_clean_screenshot(page_alice, shot_create_modal, full_page=False)
            results["screenshots"].append(str(shot_create_modal))

            page_alice.click("#btn-submit-group")
            page_alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_alice.wait_for_function(
                """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle'""",
                timeout=10000,
            )
            assert page_alice.locator("#active-group-currency").inner_text().strip() == "EUR · €"
            assert page_alice.locator("#composer-currency-prefix").inner_text().strip() == "€"
            assert page_alice.locator("#active-group-desc").inner_text().strip() == group_desc_text
            invite_code = page_alice.locator("#group-invite-code").text_content().strip()
            assert re.match(r"^[A-Z0-9-]{6,}$", invite_code), f"Unexpected invite code: {invite_code!r}"
            group_id = page_alice.locator("#group-select").input_value()
            assert group_id, "Expected active group ID"
            record_pass(
                "3. Group Creation with EUR Currency",
                f"Created 'Winter Holiday Circle' (currency=EUR · €, id={group_id}, invite={invite_code})",
            )

            # ------------------------------------------------------------------
            # 4. URL-Only Present + Price Auto-Extraction, Unpriced Handling, Edit & Delete
            # ------------------------------------------------------------------
            assert page_alice.locator("#surprise-shield-banner").is_visible()

            check_size_reselection(page_alice, rust_server.base_url)

            # Present #1: JSON-LD price 68.00 EUR (Ceramic Pour-Over)
            fetch_and_add_present(
                page_alice,
                store_server.product_url("ceramic-pour-over"),
                "Handcrafted Ceramic Pour-Over Coffee Set",
                expect_image=True,
                expected_price="68.00",
            )
            pour_over_card_alice = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")'
            )
            assert pour_over_card_alice.locator(".price-badge").inner_text().strip() == "€68.00"

            # Present #2: OpenGraph product:price:amount 95.00 EUR (Merino Throw Blanket)
            fetch_and_add_present(
                page_alice,
                store_server.product_url("merino-throw-blanket"),
                "Woven Merino Wool Throw Blanket",
                expect_image=True,
                expected_price="95.00",
            )
            merino_card_alice = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")'
            )
            assert merino_card_alice.locator(".price-badge").inner_text().strip() == "€95.00"

            # Edit Present #2 description & confirm price preserved in Edit modal
            merino_card_alice.locator('[data-action="edit-present"]').click()
            page_alice.wait_for_selector("#modal-edit-present[open]", state="visible", timeout=10000)
            assert page_alice.input_value("#input-edit-price").strip() == "95.00"
            edited_desc = (
                "Soft herringbone-woven 100% Australian merino wool throw in forest sage & cream — King size preferred."
            )
            page_alice.fill("#edit-present-description", edited_desc)
            page_alice.click("#btn-save-present")
            page_alice.wait_for_selector("#modal-edit-present[open]", state="hidden", timeout=10000)
            page_alice.locator('#my-wishlist-grid .present-card__desc:has-text("King size preferred")').wait_for(
                state="visible", timeout=10000
            )
            assert merino_card_alice.locator(".price-badge").inner_text().strip() == "€95.00"

            # Present #3 (temporary): Unpriced standard HTML product (monogram fallback + omitted price badge) -> Delete
            fetch_and_add_present(
                page_alice,
                store_server.product_url("botanical-print-book"),
                "Field Guide to Pressed Botanicals",
                expect_image=False,
                expected_price=None,
            )
            book_card = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Field Guide to Pressed Botanicals")'
            )
            assert book_card.locator(".present-card__monogram").is_visible()
            assert book_card.locator(".price-badge").count() == 0, "Unpriced card should omit .price-badge"
            book_card.locator('[data-action="delete-present"]').click()
            page_alice.wait_for_selector("#modal-confirm-delete[open]", state="visible", timeout=10000)
            page_alice.click("#btn-confirm-delete")
            page_alice.wait_for_selector("#modal-confirm-delete[open]", state="hidden", timeout=10000)
            book_card.wait_for(state="detached", timeout=10000)

            assert page_alice.locator("#my-wishlist-grid .present-card").count() == 2
            assert_all_visible_images_loaded(page_alice, "alice-my-wishlist")
            assert_no_horizontal_overflow(page_alice, "alice-my-wishlist")

            shot_alice_wish = shots_dir / "04_desktop_alice_my_wishlist.png"
            take_clean_screenshot(page_alice, shot_alice_wish, full_page=True)
            results["screenshots"].append(str(shot_alice_wish))

            alice_present_1_id = pour_over_card_alice.get_attribute("data-present-id")
            alice_present_2_id = merino_card_alice.get_attribute("data-present-id")
            assert alice_present_1_id and alice_present_2_id

            record_pass(
                "4. URL Price Auto-Extraction (JSON-LD + OpenGraph + Unpriced) + Edit/Delete",
                "Auto-filled €68.00 (JSON-LD) & €95.00 (OpenGraph); unpriced book omitted price badge & deleted cleanly",
            )

            # ------------------------------------------------------------------
            # 5. Bob signs in, joins group, adds priced wish (€145.00), claims Alice #1 (€68.00)
            # ------------------------------------------------------------------
            ctx_bob = create_context(browser, {"width": 1440, "height": 900})
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-desktop")

            sign_in_via_google_oauth(page_bob, rust_server.base_url, "bob", "Bob Chen")
            assert oauth_server.state.stats["pkce_verified"] == 2
            accept_cookies_if_shown(page_bob)

            page_bob.click("#btn-empty-join-group")
            page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
            page_bob.fill("#input-invite-code", invite_code)
            shot_join_modal = shots_dir / "05_desktop_join_group_modal.png"
            take_clean_screenshot(page_bob, shot_join_modal, full_page=False)
            results["screenshots"].append(str(shot_join_modal))

            page_bob.click("#btn-submit-join")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            fetch_and_add_present(
                page_bob,
                store_server.product_url("mechanical-keyboard"),
                "Walnut Mechanical Keyboard — Tactile",
                expect_image=True,
                expected_price="145.00",
            )
            assert page_bob.locator('#my-wishlist-grid .price-badge:has-text("€145.00")').is_visible()

            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            alice_sec_bob = page_bob.locator('.recipient-section:has-text("Alice Rivera")')
            alice_sec_bob.wait_for(state="visible", timeout=10000)
            assert alice_sec_bob.locator('.status-badge:has-text("Available")').count() == 2
            assert alice_sec_bob.locator('.price-badge:has-text("€68.00")').is_visible()
            assert alice_sec_bob.locator('.price-badge:has-text("€95.00")').is_visible()

            pour_over_card_bob = alice_sec_bob.locator(
                f'.present-card[data-present-id="{alice_present_1_id}"]'
            )
            pour_over_card_bob.locator('[data-action="claim"]').click()
            pour_over_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            buying_item_bob = page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"]'
            )
            buying_item_bob.wait_for(state="visible", timeout=10000)
            assert "For Alice Rivera" in buying_item_bob.inner_text()
            assert "€68.00" in buying_item_bob.inner_text()
            assert_all_visible_images_loaded(page_bob, "bob-my-buying")

            record_pass(
                "5. Bob OAuth2 Join + Priced JSON-LD Wish (€145.00) + Claim Alice #1 (€68.00)",
                "Bob joined, auto-extracted €145.00 keyboard, saw €68.00/€95.00 on Group Wishlists, claimed #1",
            )

            # ------------------------------------------------------------------
            # 6. Carol signs in, joins, verifies Claimed by Bob + CSRF 403 + 409 Conflict + claims #2
            # ------------------------------------------------------------------
            ctx_carol = create_context(browser, {"width": 1440, "height": 900})
            page_carol = ctx_carol.new_page()
            err_carol = PageErrorTracker(page_carol, "carol-desktop")

            sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
            assert oauth_server.state.stats["pkce_verified"] == 3
            accept_cookies_if_shown(page_carol)

            page_carol.click("#btn-empty-join-group")
            page_carol.fill("#input-invite-code", invite_code)
            page_carol.click("#btn-submit-join")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            page_carol.click("#tab-others-wishlists")
            page_carol.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

            pour_over_card_carol = page_carol.locator(
                f'.present-card[data-present-id="{alice_present_1_id}"]'
            )
            pour_over_card_carol.locator('.status-badge:has-text("Claimed by Bob Chen")').wait_for(
                state="visible", timeout=10000
            )
            already_btn = pour_over_card_carol.locator('button:has-text("Already claimed")')
            assert already_btn.is_visible() and already_btn.is_disabled()

            # CSRF check without X-Requested-With -> 403 csrf_rejected
            csrf_resp = ctx_carol.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{alice_present_1_id}/claim"
            )
            assert csrf_resp.status == 403 and csrf_resp.json().get("error") == "csrf_rejected"

            # Anti-double-buying API check -> 409 Conflict
            conflict_resp = ctx_carol.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{alice_present_1_id}/claim",
                headers=CSRF_HEADERS,
            )
            assert conflict_resp.status == 409

            merino_card_carol = page_carol.locator(
                f'.present-card[data-present-id="{alice_present_2_id}"]'
            )
            merino_card_carol.locator('[data-action="claim"]').click()
            merino_card_carol.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            record_pass(
                "6. Carol Coordination + Anti-Double-Buying (UI + CSRF 403 + API 409)",
                "Carol saw Claimed by Bob Chen (disabled), CSRF 403 & duplicate claim 409 verified, claimed #2 (€95.00)",
            )

            # ------------------------------------------------------------------
            # 7. People & Families: Subgroups, Non-Login Children, Optional Emails
            # ------------------------------------------------------------------
            page_alice.reload(wait_until="networkidle")
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)

            # Create subgroup "The Rivera Household"
            page_alice.click("#btn-new-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
            page_alice.fill("#input-subgroup-name", "The Rivera Household")
            page_alice.fill("#input-subgroup-desc", "Alice, Leo & Grandma Elena")
            page_alice.click("#btn-save-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)
            page_alice.locator('#subgroups-grid .subgroup-card:has-text("The Rivera Household")').wait_for(
                state="visible", timeout=10000
            )

            # Create subgroup "The Chen Family"
            page_alice.click("#btn-new-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
            page_alice.fill("#input-subgroup-name", "The Chen Family")
            page_alice.fill("#input-subgroup-desc", "Bob's household")
            page_alice.click("#btn-save-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)
            page_alice.locator('#subgroups-grid .subgroup-card:has-text("The Chen Family")').wait_for(
                state="visible", timeout=10000
            )

            rivera_sg_id = page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Rivera Household")'
            ).get_attribute("data-subgroup-id")
            chen_sg_id = page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Chen Family")'
            ).get_attribute("data-subgroup-id")
            assert rivera_sg_id and chen_sg_id

            # Add non-login child "Leo Rivera" (NO email!) in "The Rivera Household"
            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Leo Rivera")
            page_alice.fill("#input-person-email", "")
            page_alice.fill("#input-person-notes", "Age 6 · loves wooden trains & space")
            page_alice.select_option("#select-person-subgroup", rivera_sg_id)
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)

            leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
            leo_row.wait_for(state="visible", timeout=10000)
            assert "No login" in leo_row.inner_text()
            assert "No email" in leo_row.inner_text()
            assert "Age 6 · loves wooden trains & space" in leo_row.inner_text()

            # Add non-login relative "Grandma Elena" WITH optional email "elena@example.com"
            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Grandma Elena")
            page_alice.fill("#input-person-email", "elena@example.com")
            page_alice.fill("#input-person-notes", "Loves botanical art & herbal teas")
            page_alice.select_option("#select-person-subgroup", rivera_sg_id)
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)

            elena_row = page_alice.locator('#people-list .person-row:has-text("Grandma Elena")')
            elena_row.wait_for(state="visible", timeout=10000)
            assert "No login" in elena_row.inner_text()
            assert "elena@example.com" in elena_row.inner_text()

            # Add optional contact email "bob.family@example.com" to signed-in member Bob Chen
            bob_row = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
            bob_row.locator('[data-action="edit-member-email"]').click()
            page_alice.wait_for_selector("#modal-member-email[open]", state="visible", timeout=10000)
            page_alice.fill("#input-member-contact-email", "bob.family@example.com")
            page_alice.click("#btn-save-member-email")
            page_alice.wait_for_selector("#modal-member-email[open]", state="hidden", timeout=10000)
            bob_row.locator('.recipient-badge--email:has-text("Contact: bob.family@example.com")').wait_for(
                state="visible", timeout=10000
            )

            # Assign Alice Rivera -> The Rivera Household & Bob Chen -> The Chen Family via 1-click dropdowns
            alice_select = page_alice.locator(
                '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
            )
            alice_select.select_option(rivera_sg_id)
            page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Rivera Household") .member-chip:has-text("Alice Rivera")'
            ).wait_for(state="visible", timeout=10000)

            bob_select = page_alice.locator(
                '#people-list .person-row:has-text("Bob Chen") select[data-action="assign-subgroup"]'
            )
            bob_select.select_option(chen_sg_id)
            page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Chen Family") .member-chip:has-text("Bob Chen")'
            ).wait_for(state="visible", timeout=10000)

            assert_no_horizontal_overflow(page_alice, "people-and-families-desktop")
            shot_people = shots_dir / "14_desktop_people_and_families.png"
            take_clean_screenshot(page_alice, shot_people, full_page=True)
            results["screenshots"].append(str(shot_people))

            record_pass(
                "7. People & Families (Subgroups, Non-Login Children & Optional Contact Emails)",
                "Created 2 subgroups, Leo Rivera (no email), Grandma Elena (elena@example.com), Bob contact email, assigned families",
            )

            # ------------------------------------------------------------------
            # 8. Gifts for Non-Login Child & Shared Subgroup Unit + Generalized Surprise Shield
            # ------------------------------------------------------------------
            # Alice adds Nordic Beechwood Train Set (€42.50) for Child Leo via + Add gift modal
            leo_row.locator('[data-action="add-for-target"]').click()
            fetch_and_submit_target_present(
                page_alice,
                store_server.product_url("wooden-train-set"),
                "Nordic Beechwood Train Set",
                expected_price="42.50",
            )

            # Alice adds Fireside Family Board Game Trio (€55.00) for The Rivera Household via + Add shared gift
            rivera_card = page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Rivera Household")'
            )
            rivera_card.locator('[data-action="add-for-target"]').click()
            fetch_and_submit_target_present(
                page_alice,
                store_server.product_url("board-game-bundle"),
                "Fireside Family Board Game Trio",
                expected_price="55.00",
            )

            # Alice checks My Wishlist: sees shared household wish under Surprise Shield with ZERO buyer fields
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#my-subgroup-wishlist-section", state="visible", timeout=10000)
            assert "Shared wishes for The Rivera Household" in page_alice.locator(
                "#my-subgroup-wishlist-title"
            ).inner_text()
            rivera_shared_card_alice = page_alice.locator(
                '#my-subgroup-wishlist-grid .present-card:has-text("Fireside Family Board Game Trio")'
            )
            rivera_shared_card_alice.wait_for(state="visible", timeout=10000)
            assert rivera_shared_card_alice.locator(".price-badge").inner_text().strip() == "€55.00"
            rivera_shared_present_id = rivera_shared_card_alice.get_attribute("data-present-id")
            assert rivera_shared_present_id

            # Alice opens Group Wishlists: sees Leo Rivera (No login) so parents/relatives can coordinate!
            page_alice.click("#tab-others-wishlists")
            page_alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            leo_sec_alice = page_alice.locator('.recipient-section:has-text("Leo Rivera")')
            leo_sec_alice.wait_for(state="visible", timeout=10000)
            assert "No login" in leo_sec_alice.inner_text()
            leo_train_card_alice = leo_sec_alice.locator(
                '.present-card:has-text("Nordic Beechwood Train Set")'
            )
            leo_train_card_alice.wait_for(state="visible", timeout=10000)
            assert leo_train_card_alice.locator(".price-badge").inner_text().strip() == "€42.50"
            leo_train_present_id = leo_train_card_alice.get_attribute("data-present-id")
            assert leo_train_present_id
            # Alice's own subgroup ("Shared for The Rivera Household") MUST NOT appear in her Group Wishlists!
            assert (
                page_alice.locator('.recipient-section:has-text("Shared for The Rivera Household")').count()
                == 0
            ), "SURPRISE SHIELD VIOLATION: Alice saw her own subgroup in Group Wishlists!"

            # Bob reloads Group Wishlists -> sees Shared for The Rivera Household (€55.00) & Leo Rivera (€42.50) -> claims BOTH!
            page_bob.reload(wait_until="networkidle")
            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

            rivera_sec_bob = page_bob.locator(
                '.recipient-section:has-text("Shared for The Rivera Household")'
            )
            rivera_sec_bob.wait_for(state="visible", timeout=10000)
            shared_card_bob = rivera_sec_bob.locator(
                f'.present-card[data-present-id="{rivera_shared_present_id}"]'
            )
            assert shared_card_bob.locator(".price-badge").inner_text().strip() == "€55.00"
            shared_card_bob.locator('[data-action="claim"]').click()
            shared_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            leo_card_bob = page_bob.locator(
                f'.present-card[data-present-id="{leo_train_present_id}"]'
            )
            assert leo_card_bob.locator(".price-badge").inner_text().strip() == "€42.50"
            leo_card_bob.locator('[data-action="claim"]').click()
            leo_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            # Carol reloads Group Wishlists -> sees "Claimed by Bob Chen" (locked) on Alice #1, Leo's train & Rivera shared!
            page_carol.reload(wait_until="networkidle")
            page_carol.click("#tab-others-wishlists")
            page_carol.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            for pid, label in (
                (alice_present_1_id, "Alice Pour-Over"),
                (leo_train_present_id, "Leo Wooden Train Set"),
                (rivera_shared_present_id, "Rivera Household Board Game Trio"),
            ):
                card = page_carol.locator(f'.present-card[data-present-id="{pid}"]')
                card.locator('.status-badge:has-text("Claimed by Bob Chen")').wait_for(
                    state="visible", timeout=10000
                )
                btn = card.locator('button:has-text("Already claimed")')
                assert btn.is_visible() and btn.is_disabled(), f"Expected locked button on {label}"

            assert_all_visible_images_loaded(page_carol, "carol-group-wishlists-v2")
            assert_no_horizontal_overflow(page_carol, "carol-group-wishlists-v2")
            shot_carol_group = shots_dir / "07_desktop_carol_group_wishlists.png"
            take_clean_screenshot(page_carol, shot_carol_group, full_page=True)
            results["screenshots"].append(str(shot_carol_group))

            # CRITICAL SUBGROUP SURPRISE SHIELD CHECK (DOM + Intercepted API + Oracle + 409 Anti-Self-Claim)
            intercepted_alice_my: list[dict[str, Any]] = []
            intercepted_alice_others: list[dict[str, Any]] = []

            def capture_alice_api(resp: Any) -> None:
                if resp.status != 200:
                    return
                if f"/api/groups/{group_id}/my-wishlist" in resp.url:
                    intercepted_alice_my.append(resp.json())
                elif f"/api/groups/{group_id}/others-wishlists" in resp.url:
                    intercepted_alice_others.append(resp.json())

            page_alice.on("response", capture_alice_api)
            page_alice.reload(wait_until="networkidle")
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#my-wishlist-grid .present-card", state="visible", timeout=10000)
            page_alice.wait_for_selector("#my-subgroup-wishlist-grid .present-card", state="visible", timeout=10000)

            assert intercepted_alice_my, "Failed to intercept Alice GET /my-wishlist"
            my_payload = intercepted_alice_my[-1]
            assert len(my_payload.get("presents", [])) == 2
            assert len(my_payload.get("subgroup_presents", [])) == 1
            leaked_my = find_forbidden_keys(my_payload)
            assert not leaked_my, f"PRIVACY VIOLATION in Alice /my-wishlist (personal + subgroup): {leaked_my}"

            assert intercepted_alice_others, "Failed to intercept Alice GET /others-wishlists"
            others_payload = intercepted_alice_others[-1]
            visible_sg_names = [s.get("subgroup", {}).get("name") for s in others_payload.get("subgroups", [])]
            assert "The Rivera Household" not in visible_sg_names, (
                f"SUBGROUP SURPRISE SHIELD VIOLATION: Rivera Household returned in Alice /others-wishlists: {visible_sg_names}"
            )

            # Check rendered DOM inside BOTH Alice's personal AND shared subgroup wishlist grids
            for grid_sel in ("#my-wishlist-grid", "#my-subgroup-wishlist-grid"):
                txt = page_alice.locator(grid_sel).inner_text()
                for forbidden_word in ("Bob", "Carol", "Claimed", "Purchased", "buying"):
                    assert forbidden_word.lower() not in txt.lower(), (
                        f"PRIVACY VIOLATION! Found {forbidden_word!r} in {grid_sel}: {txt}"
                    )

            # Oracle resistance on Alice's personal wishes (claimed vs unclaimed -> identical 403)
            create_temp = ctx_alice.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents",
                data=json.dumps(
                    {
                        "name": "Oracle Resistance Test Book",
                        "description": "Unclaimed wish for oracle resistance check",
                        "url": store_server.product_url("botanical-print-book"),
                        "image_url": "",
                    }
                ),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            )
            assert create_temp.status == 201
            unclaimed_id = create_temp.json()["present"]["id"]

            oracle_claimed = ctx_alice.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{alice_present_1_id}/claim",
                headers=CSRF_HEADERS,
            )
            oracle_unclaimed = ctx_alice.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{unclaimed_id}/claim",
                headers=CSRF_HEADERS,
            )
            assert oracle_claimed.status == 403 and oracle_unclaimed.status == 403
            assert oracle_claimed.json() == oracle_unclaimed.json()
            assert oracle_claimed.json().get("error") == "self_action_forbidden"
            assert (
                ctx_alice.request.delete(
                    f"{rust_server.base_url}/api/groups/{group_id}/presents/{unclaimed_id}",
                    headers=CSRF_HEADERS,
                ).status
                == 204
            )

            # Alice direct POST /claim on her own subgroup's shared gift -> MUST return 403 self_action_forbidden!
            sg_self_claim = ctx_alice.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{rivera_shared_present_id}/claim",
                headers=CSRF_HEADERS,
            )
            assert sg_self_claim.status == 403, (
                f"Expected 403 on Alice claiming own subgroup gift, got {sg_self_claim.status}: {sg_self_claim.text()}"
            )
            assert sg_self_claim.json().get("error") == "self_action_forbidden"

            # Bob attempting PUT /subgroups/assign to join The Rivera Household while holding active claim on its shared gift -> 409 Conflict!
            bob_me = ctx_bob.request.get(f"{rust_server.base_url}/api/me").json()
            bob_user_id = (bob_me.get("user") or bob_me)["id"]
            bob_join_rivera = ctx_bob.request.put(
                f"{rust_server.base_url}/api/groups/{group_id}/subgroups/assign",
                data=json.dumps(
                    {
                        "target_kind": "account_user",
                        "target_id": bob_user_id,
                        "subgroup_id": rivera_sg_id,
                    }
                ),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            )
            assert bob_join_rivera.status == 409, (
                f"Expected HTTP 409 Conflict when Bob tries to join Rivera Household while holding active claim on its shared gift, got {bob_join_rivera.status}: {bob_join_rivera.text()}"
            )

            # BLOCKER-2 Subgroup Assignment Oracle Resistance:
            # Alice (member of The Rivera Household) attempting PUT /subgroups/assign to assign Carol OR Bob into
            # The Rivera Household MUST return identical HTTP 403 self_action_forbidden (prevents probing who claimed her family's gift!).
            carol_me = ctx_carol.request.get(f"{rust_server.base_url}/api/me").json()
            carol_user_id = (carol_me.get("user") or carol_me)["id"]
            alice_assign_carol = ctx_alice.request.put(
                f"{rust_server.base_url}/api/groups/{group_id}/subgroups/assign",
                data=json.dumps(
                    {
                        "target_kind": "account_user",
                        "target_id": carol_user_id,
                        "subgroup_id": rivera_sg_id,
                    }
                ),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            )
            alice_assign_bob = ctx_alice.request.put(
                f"{rust_server.base_url}/api/groups/{group_id}/subgroups/assign",
                data=json.dumps(
                    {
                        "target_kind": "account_user",
                        "target_id": bob_user_id,
                        "subgroup_id": rivera_sg_id,
                    }
                ),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            )
            assert alice_assign_carol.status == 403, (
                f"Expected HTTP 403 when Alice assigns Carol into Alice's own subgroup, got {alice_assign_carol.status}: {alice_assign_carol.text()}"
            )
            assert alice_assign_bob.status == 403, (
                f"Expected HTTP 403 when Alice assigns Bob into Alice's own subgroup, got {alice_assign_bob.status}: {alice_assign_bob.text()}"
            )
            assert alice_assign_carol.json().get("error") == "self_action_forbidden"
            assert alice_assign_bob.json() == alice_assign_carol.json(), (
                f"SUBGROUP ASSIGN ORACLE LEAK: Alice->Bob {alice_assign_bob.json()} vs Alice->Carol {alice_assign_carol.json()}"
            )

            record_pass(
                "8. Child Gifts + Shared Subgroup Gifts + Generalized Surprise Shield (API + DOM + 403 + 409)",
                "Leo's €42.50 train & Rivera €55.00 game claimed by Bob; Carol saw locked badges; Alice blind on personal & subgroup (0 keys); self-claim 403; Bob join-claimed-subgroup 409; Alice assign-to-own-subgroup oracle 403",
            )

            # ------------------------------------------------------------------
            # 9. Private Total & Per-Subgroup Budgets (Dual-Segment Bars + Privacy + Purchase/Unclaim)
            # ------------------------------------------------------------------
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)

            # Progressive disclosure: #btn-edit-budgets is hidden until budgets are configured; use .budget-empty CTA
            assert page_bob.locator("#btn-edit-budgets").is_hidden(), (
                "Expected #btn-edit-budgets to be hidden when no budgets are configured yet"
            )
            page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
            page_bob.fill("#input-total-budget", "220.00")
            page_bob.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
            page_bob.fill(f"#input-subgroup-budget-{chen_sg_id}", "100.00")
            page_bob.click("#btn-save-budgets")
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

            # Verify #btn-edit-budgets is now visible and labeled "Edit Budgets"
            page_bob.wait_for_selector("#btn-edit-budgets", state="visible", timeout=10000)
            assert page_bob.locator("#btn-edit-budgets").inner_text().strip() == "Edit Budgets"

            # Verify exact API budget math for Bob:
            # Rivera Household = €68.00 (Alice) + €42.50 (Leo) + €55.00 (Rivera shared) = €165.50 (16550 cents)
            bob_budget_api = ctx_bob.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-budget"
            ).json()["budget"]
            assert bob_budget_api["total_budget_cents"] == 22000
            assert bob_budget_api["total_committed_cents"] == 16550
            assert bob_budget_api["total_remaining_cents"] == 5450
            assert bob_budget_api["total_status"] == "under"

            rivera_bucket = next(
                s for s in bob_budget_api["subgroups"] if s["subgroup_id"] == rivera_sg_id
            )
            chen_bucket = next(
                s for s in bob_budget_api["subgroups"] if s["subgroup_id"] == chen_sg_id
            )
            assert rivera_bucket["budget_cents"] == 15000
            assert rivera_bucket["committed_cents"] == 16550
            assert rivera_bucket["remaining_cents"] == -1550
            assert rivera_bucket["status"] == "over"
            assert chen_bucket["budget_cents"] == 10000
            assert chen_bucket["committed_cents"] == 0
            assert chen_bucket["status"] == "under"

            # Verify DOM: Explicit "On track" on Total Budget + single-line "Over budget" on Rivera Household (UX-DES-10)
            total_summary_text = page_bob.locator("#budget-total-summary").inner_text()
            assert "€165.50" in total_summary_text
            assert "€220.00" in total_summary_text
            assert "On track" in total_summary_text
            assert "€54.50 remaining" in total_summary_text
            assert page_bob.locator("#budget-total-summary .status-badge--on-track svg").is_visible()

            rivera_budget_card = page_bob.locator(
                '#budget-subgroups-grid .budget-subgroup-card:has-text("The Rivera Household")'
            )
            rivera_budget_card.wait_for(state="visible", timeout=10000)
            rivera_card_text = rivera_budget_card.inner_text()
            assert "Over budget" in rivera_card_text
            assert "€165.50 / €150.00" in rivera_card_text
            assert "€15.50 over budget" in rivera_card_text
            over_badge = rivera_budget_card.locator(".status-badge--over-budget")
            assert over_badge.locator("svg").is_visible()
            over_badge_box = over_badge.bounding_box()
            assert over_badge_box is not None and over_badge_box["height"] <= 34, (
                f"Expected single-line Over budget badge (height <= 34px), got {over_badge_box}"
            )

            # Verify valid role="progressbar" attributes on budget meters
            pb_count = page_bob.locator('#budget-overview-card [role="progressbar"]').count()
            assert pb_count >= 3, f"Expected >= 3 ARIA progressbars (total + 2 families), got {pb_count}"

            # UX-DES-09: STRICTLY ZERO budget pills on Group Wishlists (private budgets stay inside Shopping & Budgets!)
            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            assert page_bob.locator(".budget-context-pill").count() == 0, (
                "UX-DES-09 VIOLATION: Found .budget-context-pill leaked onto Group Wishlists!"
            )

            # Verify STRICT BUDGET PRIVACY: Alice's /my-budget returns total_budget_cents: null & zero caps!
            alice_budget_api = ctx_alice.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-budget"
            ).json()["budget"]
            assert alice_budget_api["total_budget_cents"] is None, (
                f"BUDGET PRIVACY VIOLATION: Alice saw total_budget_cents={alice_budget_api['total_budget_cents']}"
            )
            assert all(s["budget_cents"] is None for s in alice_budget_api["subgroups"]), (
                f"BUDGET PRIVACY VIOLATION: Alice saw subgroup budgets: {alice_budget_api['subgroups']}"
            )

            # Bob marks Alice's Pour-Over (€68.00) as Purchased -> Purchased shifts to €68.00 without double-counting Committed!
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            # Verify non-login shopping label: "For Leo Rivera · No login" (NOT "· Child")
            leo_buying_text = page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{leo_train_present_id}"]'
            ).inner_text()
            assert "For Leo Rivera · No login" in leo_buying_text, (
                f"Expected 'For Leo Rivera · No login' in shopping row, got: {leo_buying_text!r}"
            )
            assert "· Child" not in leo_buying_text

            purchase_btn = page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"] [data-action="toggle-purchase"]'
            )
            purchase_btn.click()
            page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"] [data-action="toggle-purchase"][aria-pressed="true"]'
            ).wait_for(state="visible", timeout=10000)
            assert "3 gifts committed · 1 purchased · €165.50 priced" in page_bob.locator(
                "#my-buying-stats"
            ).inner_text()
            bob_budget_purchased = ctx_bob.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-budget"
            ).json()["budget"]
            assert bob_budget_purchased["total_purchased_cents"] == 6800
            assert bob_budget_purchased["total_committed_cents"] == 16550

            # UX-DES-07: Verify dual-segment progress bars (.budget-progress__purchased + .budget-progress__committed) & rich aria-valuetext
            for scope_sel, scope_name in (
                ("#budget-total-summary", "Total Budget"),
                ('#budget-subgroups-grid .budget-subgroup-card:has-text("The Rivera Household")', "Rivera Household"),
            ):
                scope = page_bob.locator(scope_sel)
                assert scope.locator(".budget-progress__purchased").is_visible(), (
                    f"Missing .budget-progress__purchased on {scope_name}"
                )
                assert scope.locator(".budget-progress__committed").is_visible(), (
                    f"Missing .budget-progress__committed on {scope_name}"
                )
                vtext = scope.locator('[role="progressbar"]').get_attribute("aria-valuetext") or ""
                assert "€68.00 purchased" in vtext and "€97.50 to buy" in vtext, (
                    f"Expected purchased & to-buy figures in {scope_name} aria-valuetext, got: {vtext!r}"
                )

            assert_all_visible_images_loaded(page_bob, "bob-shopping-budgets")
            assert_no_horizontal_overflow(page_bob, "bob-shopping-budgets")
            shot_bob_buying = shots_dir / "06_desktop_bob_my_buying.png"
            take_clean_screenshot(page_bob, shot_bob_buying, full_page=True)
            results["screenshots"].append(str(shot_bob_buying))

            # Unclaim & Re-claim live budget transition: Carol releases #2 (€95.00), Bob claims -> Total crosses Over Budget -> Bob releases -> Total returns On Track -> Carol re-claims
            page_carol.click("#tab-my-buying")
            page_carol.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            page_carol.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_2_id}"] [data-action="unclaim"]'
            ).click()
            page_carol.locator('#my-buying-list:has-text("Your shopping list is empty")').wait_for(
                state="visible", timeout=10000
            )

            page_bob.reload(wait_until="networkidle")
            page_bob.click("#tab-others-wishlists")
            merino_card_bob = page_bob.locator(f'.present-card[data-present-id="{alice_present_2_id}"]')
            merino_card_bob.locator('.status-badge:has-text("Available")').wait_for(state="visible", timeout=10000)
            merino_card_bob.locator('[data-action="claim"]').click()
            merino_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )
            # Now Bob's total committed = €165.50 + €95.00 = €260.50 > €220.00 -> Total is over_budget!
            bob_over_total = ctx_bob.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-budget"
            ).json()["budget"]
            assert bob_over_total["total_committed_cents"] == 26050
            assert bob_over_total["total_status"] == "over"

            # Bob releases Merino Throw -> Total returns to €165.50 (under), Carol re-claims it!
            merino_card_bob.locator('[data-action="unclaim"]').click()
            merino_card_bob.locator('.status-badge:has-text("Available")').wait_for(state="visible", timeout=10000)
            bob_restored = ctx_bob.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-budget"
            ).json()["budget"]
            assert bob_restored["total_committed_cents"] == 16550
            assert bob_restored["total_status"] == "under"

            page_carol.reload(wait_until="networkidle")
            page_carol.click("#tab-others-wishlists")
            page_carol.locator(f'.present-card[data-present-id="{alice_present_2_id}"] [data-action="claim"]').click()
            page_carol.locator(
                f'.present-card[data-present-id="{alice_present_2_id}"] .status-badge:has-text("You\'re buying this")'
            ).wait_for(state="visible", timeout=10000)

            record_pass(
                "9. Private Total & Per-Subgroup Budgets (Dual-Segment Bars + Zero Group Leaks + Privacy + Purchase/Unclaim)",
                "Bob: Total €165.50/€220.00 (On track), Rivera €165.50/€150.00 (single-line Over budget), dual-segment bars + aria-valuetext verified, 0 budget pills on Group Wishlists, For Leo Rivera · No login; Alice budget null",
            )

            # ------------------------------------------------------------------
            # 10. Plain-File Disk Persistence (incl. nested data/budgets/<group_id>/<user_id>.json) & Restart
            # ------------------------------------------------------------------
            expected_counts = {
                "users": 3,
                "groups": 1,
                "presents": 5,  # Alice 2 + Bob 1 + Leo 1 + Rivera shared 1
                "sessions": 3,
            }
            for subdir, min_count in expected_counts.items():
                folder = data_dir / subdir
                assert folder.is_dir(), f"Missing plain-file directory: {folder}"
                json_files = sorted(folder.glob("*.json"))
                assert len(json_files) >= min_count, (
                    f"Expected >= {min_count} files in {subdir}, found {len(json_files)}"
                )
                for jf in json_files:
                    raw_text = jf.read_text(encoding="utf-8")
                    assert "\n" in raw_text, f"Expected human-readable pretty JSON in {jf}"
                    parsed = json.loads(raw_text)
                    assert isinstance(parsed, dict), f"Expected JSON object in {jf}"
                results["data_files"][subdir] = [f.name for f in json_files]

            # Verify nested per-group/per-user budget file: data/budgets/<group_id>/<bob_user_id>.json
            bob_budget_file = data_dir / "budgets" / group_id / f"{bob_user_id}.json"
            assert bob_budget_file.is_file(), (
                f"Expected nested budget plain file at {bob_budget_file}"
            )
            budget_raw = bob_budget_file.read_text(encoding="utf-8")
            assert "\n" in budget_raw, f"Expected pretty JSON in {bob_budget_file}"
            budget_parsed = json.loads(budget_raw)
            assert budget_parsed.get("total_budget_cents") == 22000
            results["data_files"]["budgets"] = [str(bob_budget_file.relative_to(data_dir))]

            old_pid = rust_server.proc.pid if rust_server.proc else None
            rust_server.restart()
            new_pid = rust_server.proc.pid if rust_server.proc else None
            assert old_pid != new_pid, "Expected a brand-new OS process after server restart"

            # Reload Bob -> verify prices, 3 claims (1 purchased), Total & Per-Family Budgets persisted!
            page_bob.reload(wait_until="networkidle")
            page_bob.wait_for_function(
                """() => document.getElementById('user-profile-name')?.textContent?.trim() === 'Bob Chen'""",
                timeout=10000,
            )
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            assert page_bob.locator("#my-buying-list .buying-item").count() == 3
            assert "3 gifts committed · 1 purchased · €165.50 priced" in page_bob.locator(
                "#my-buying-stats"
            ).inner_text()
            assert "€54.50 remaining" in page_bob.locator("#budget-total-summary").inner_text()
            assert "€165.50 / €150.00" in page_bob.locator("#budget-subgroups-grid").inner_text()
            assert "Over budget" in page_bob.locator("#budget-subgroups-grid").inner_text()

            # Reload Alice -> verify 2 personal wishes + 1 shared Rivera wish (0 leaked keys), People & Families intact!
            post_restart_wishlist: list[dict[str, Any]] = []
            page_alice.on(
                "response",
                lambda r: post_restart_wishlist.append(r.json())
                if f"/api/groups/{group_id}/my-wishlist" in r.url and r.status == 200
                else None,
            )
            page_alice.reload(wait_until="networkidle")
            page_alice.wait_for_function(
                """() => document.getElementById('user-profile-name')?.textContent?.trim() === 'Alice Rivera'""",
                timeout=10000,
            )
            assert page_alice.locator("#active-group-currency").inner_text().strip() == "EUR · €"
            assert page_alice.locator("#my-wishlist-grid .present-card").count() == 2
            assert page_alice.locator("#my-subgroup-wishlist-grid .present-card").count() == 1
            assert post_restart_wishlist and not find_forbidden_keys(post_restart_wishlist[-1])

            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
            pf_text = page_alice.locator("#panel-people-families").inner_text()
            for expected_str in (
                "The Rivera Household",
                "The Chen Family",
                "Leo Rivera",
                "Grandma Elena",
                "elena@example.com",
                "Contact: bob.family@example.com",
            ):
                assert expected_str in pf_text, f"Missing {expected_str!r} after server restart"

            record_pass(
                "10. Plain-File Persistence (incl. budgets/*.json) & Full Rust Server Restart",
                f"Verified pretty JSON in users/groups/presents/sessions/budgets; restarted PID {old_pid}->{new_pid}; prices, budgets, subgroups, kids, emails & Surprise Shield intact",
            )

            # ------------------------------------------------------------------
            # 11. Responsive (1440x900 & 390x844 Across ALL 5 Tabs) + Keyboard A11y + Zero Errors
            # ------------------------------------------------------------------
            # Desktop keyboard ArrowRight traversal across all 5 tabs
            page_bob.focus("#tab-my-wishlist")
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-my-buying").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-people-families").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-group-status").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("Home")
            assert page_bob.locator("#tab-my-wishlist").get_attribute("aria-selected") == "true"

            # Mobile viewport (390x844) checks across Landing & ALL 5 workspace tabs
            ctx_mobile = create_context(browser, {"width": 390, "height": 844})
            page_mobile = ctx_mobile.new_page()
            err_mobile = PageErrorTracker(page_mobile, "mobile-390")
            page_mobile.goto(rust_server.base_url, wait_until="networkidle")
            accept_cookies_if_shown(page_mobile)
            page_mobile.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
            assert page_mobile.locator("#btn-deploy-fly").count() == 0, (
                "#btn-deploy-fly must be removed from the mobile landing UI"
            )
            assert page_mobile.locator("#modal-deploy-fly").count() == 0, (
                "#modal-deploy-fly must be removed from the DOM"
            )
            assert page_mobile.locator(".auth-footer__inner").count() == 0, (
                ".auth-footer__inner must be removed from the DOM"
            )
            mobile_footer_links = page_mobile.locator("footer.auth-footer .legal-footer__link")
            assert mobile_footer_links.count() >= 5
            for idx in range(mobile_footer_links.count()):
                box = mobile_footer_links.nth(idx).bounding_box()
                assert box is not None and box["height"] >= 44, (
                    f"Expected mobile legal footer link #{idx} height >= 44px, got {box}"
                )
            assert_no_horizontal_overflow(page_mobile, "mobile-landing")
            assert_all_visible_images_loaded(page_mobile, "mobile-landing")
            shot_m_land = shots_dir / "08_mobile_landing.png"
            take_clean_screenshot(page_mobile, shot_m_land, full_page=True)
            results["screenshots"].append(str(shot_m_land))

            sign_in_via_google_oauth(page_mobile, rust_server.base_url, "bob", "Bob Chen")
            accept_cookies_if_shown(page_mobile)
            page_mobile.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            # Verify compact 2-row 5-tab .workspace-tabs grid on 390px mobile (<= 140px total height, each tab >= 48px tall!)
            tabs_bar_box = page_mobile.locator(".workspace-tabs").bounding_box()
            assert tabs_bar_box is not None and tabs_bar_box["height"] <= 140, (
                f"Expected compact 2-row mobile .workspace-tabs height <= 140px, got {tabs_bar_box}"
            )
            tab_boxes = [
                page_mobile.locator(sel).bounding_box()
                for sel in (
                    "#tab-my-wishlist",
                    "#tab-others-wishlists",
                    "#tab-my-buying",
                    "#tab-people-families",
                    "#tab-group-status",
                )
            ]
            assert all(b is not None and b["height"] >= 48 for b in tab_boxes), (
                f"Expected all 5 mobile tabs >= 48px tall: {tab_boxes}"
            )

            for tab_sel, panel_sel, shot_name, label in (
                ("#tab-my-wishlist", "#panel-my-wishlist", "09_mobile_my_wishlist.png", "mobile-my-wishlist"),
                ("#tab-others-wishlists", "#panel-others-wishlists", "10_mobile_group_wishlists.png", "mobile-group-wishlists"),
                ("#tab-my-buying", "#panel-my-buying", "11_mobile_my_buying.png", "mobile-shopping-budgets"),
                ("#tab-people-families", "#panel-people-families", "15_mobile_people_families.png", "mobile-people-families"),
                ("#tab-group-status", "#panel-group-status", None, "mobile-group-status"),
            ):
                page_mobile.click(tab_sel)
                page_mobile.wait_for_selector(panel_sel, state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_mobile, label)
                assert_all_visible_images_loaded(page_mobile, label)
                if shot_name:
                    shot_path = shots_dir / shot_name
                    take_clean_screenshot(page_mobile, shot_path, full_page=True)
                    results["screenshots"].append(str(shot_path))

            # Verify zero console/page/asset errors across ALL 4 browser contexts
            for tracker in (err_alice, err_bob, err_carol, err_mobile):
                tracker.assert_clean()

            record_pass(
                "11. Responsive (1440x900 & 390x844 Across All 4 Tabs) + Keyboard A11y + Zero Errors",
                "Zero overflow across all 4 tabs (desktop & 390px mobile), all 4 mobile tabs >= 44px, 4-tab keyboard nav verified, 0 console/page errors",
            )

            browser.close()
    finally:
        rust_server.stop()
        oauth_server.stop()
        store_server.stop()
        tmp_dir.cleanup()

    run_shared_purchase()
    record_pass(
        "12. Shared purchases",
        "Two buyers split an odd cent, track one purchase and transfer the lead without revealing it to the recipient",
    )

    report_path = PROOFS_DIR / "e2e_test_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def test_e2e_full() -> None:
    """Pytest entrypoint."""
    res = run_e2e_suite()
    assert len(res["checks"]) == 12
    assert all(c["status"] == "PASS" for c in res["checks"])


if __name__ == "__main__":
    print("=== Running Full Playwright E2E Test Suite (A Present For All v2) ===", flush=True)
    try:
        summary = run_e2e_suite()
        print(
            f"\nALL {len(summary['checks'])}/12 E2E SUITES PASSED! Report -> {PROOFS_DIR / 'e2e_test_report.json'}",
            flush=True,
        )
    except Exception:
        traceback.print_exc()
        sys.exit(1)
