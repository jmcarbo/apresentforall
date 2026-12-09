"""
Comprehensive Playwright E2E Test Suite for "A Present For All".

Exercises the REAL compiled Rust server against:
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (mock_google_oauth.py)
  - Local Boutique Product Store Server (mock_store_server.py)
  - Real plain-file JSON persistence on disk (including full server process restart)
  - Three independent user browser contexts (Alice Rivera, Bob Chen, Carol Patel)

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

from playwright.sync_api import Page, sync_playwright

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

CSRF_HEADERS = {"X-Requested-With": "fetch"}
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer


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


def fetch_and_add_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expect_image: bool = True,
) -> None:
    """Paste a URL, click Fetch Details, verify auto-populated metadata, and submit."""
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
            # 1. Unauthenticated Landing Page (Desktop 1440x900)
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
            page_alice.wait_for_selector("#btn-deploy-fly", state="visible", timeout=10000)
            deploy_btn_box = page_alice.locator("#btn-deploy-fly").bounding_box()
            assert deploy_btn_box is not None and deploy_btn_box["height"] >= 44, (
                f"Expected #btn-deploy-fly height >= 44px (Fitts's Law), got {deploy_btn_box}"
            )
            assert_no_horizontal_overflow(page_alice, "landing-desktop")
            assert_all_visible_images_loaded(page_alice, "landing-desktop")
            err_alice.assert_clean()

            shot_landing = shots_dir / "01_desktop_landing.png"
            take_clean_screenshot(page_alice, shot_landing, full_page=True)
            results["screenshots"].append(str(shot_landing))

            # Verify Deploy to Fly.io interactive modal on Desktop (1440x900)
            with page_alice.expect_response(
                lambda r: r.url.endswith("/api/deploy/fly-info") and r.status == 200,
                timeout=10000,
            ) as fly_info_resp_info:
                page_alice.click("#btn-deploy-fly")
            fly_info_raw = fly_info_resp_info.value.text()
            for secret_val in (rust_server.client_id, rust_server.client_secret):
                assert secret_val not in fly_info_raw, (
                    f"SECURITY VIOLATION! Test secret leaked in /api/deploy/fly-info: {secret_val!r}"
                )

            page_alice.wait_for_selector("#modal-deploy-fly[open]", state="visible", timeout=10000)
            gh_href = page_alice.locator("#btn-fly-github-deploy").get_attribute("href") or ""
            assert gh_href.endswith("/actions/workflows/fly-deploy.yml"), (
                f"Expected #btn-fly-github-deploy href to end with /actions/workflows/fly-deploy.yml, got {gh_href!r}"
            )

            page_alice.fill("#input-fly-app-name", "family-gifts-2026")
            page_alice.select_option("#select-fly-region", "mad")
            assert (
                page_alice.locator("#fly-redirect-uri-preview").inner_text().strip()
                == "https://family-gifts-2026.fly.dev/auth/google/callback"
            ), (
                f"Unexpected redirect URI preview: "
                f"{page_alice.locator('#fly-redirect-uri-preview').inner_text()!r}"
            )
            assert (
                page_alice.locator("#fly-cli-preview").inner_text().strip()
                == "./scripts/deploy_fly.sh --app family-gifts-2026 --region mad"
            ), (
                f"Unexpected CLI preview: {page_alice.locator('#fly-cli-preview').inner_text()!r}"
            )

            secrets_text = page_alice.locator("#fly-secrets-list").inner_text()
            for expected_secret_name in ("FLY_API_TOKEN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"):
                assert expected_secret_name in secrets_text, (
                    f"Expected {expected_secret_name} in #fly-secrets-list, got: {secrets_text!r}"
                )
            modal_full_text = page_alice.locator("#modal-deploy-fly").inner_text()
            for secret_val in (rust_server.client_id, rust_server.client_secret):
                assert secret_val not in modal_full_text, (
                    f"SECURITY VIOLATION! Test secret value leaked in Fly.io modal DOM: {secret_val!r}"
                )

            assert_no_horizontal_overflow(page_alice, "desktop-deploy-fly-modal")
            page_alice.evaluate(
                """() => {
                    const body = document.querySelector('#modal-deploy-fly .modal__body');
                    if (body) body.scrollTop = 0;
                }"""
            )
            pinned_top = page_alice.evaluate(
                """() => {
                    const header = document.querySelector('#modal-deploy-fly .modal__header');
                    const footer = document.querySelector('#modal-deploy-fly .modal__footer');
                    const vh = window.innerHeight;
                    const hr = header ? header.getBoundingClientRect() : null;
                    const fr = footer ? footer.getBoundingClientRect() : null;
                    return {
                        ok: !!(hr && fr && hr.top >= 0 && hr.bottom <= vh && fr.top >= 0 && fr.bottom <= vh),
                        headerRect: hr ? { top: hr.top, bottom: hr.bottom } : null,
                        footerRect: fr ? { top: fr.top, bottom: fr.bottom } : null,
                        vh,
                    };
                }"""
            )
            assert pinned_top["ok"], f"Expected pinned modal header and footer in desktop viewport: {pinned_top}"
            shot_fly_desktop = shots_dir / "12_desktop_deploy_fly_modal.png"
            take_clean_screenshot(page_alice, shot_fly_desktop, full_page=False)
            results["screenshots"].append(str(shot_fly_desktop))

            # Scroll modal body to bottom to capture complete Required Secrets + storage note + pinned footer
            page_alice.evaluate(
                """() => {
                    const body = document.querySelector('#modal-deploy-fly .modal__body');
                    if (body) body.scrollTop = body.scrollHeight;
                }"""
            )
            page_alice.wait_for_timeout(150)
            scrolled_bottom = page_alice.evaluate(
                """() => {
                    const body = document.querySelector('#modal-deploy-fly .modal__body');
                    const header = document.querySelector('#modal-deploy-fly .modal__header');
                    const footer = document.querySelector('#modal-deploy-fly .modal__footer');
                    const note = document.getElementById('fly-storage-note');
                    const vh = window.innerHeight;
                    const hr = header ? header.getBoundingClientRect() : null;
                    const fr = footer ? footer.getBoundingClientRect() : null;
                    const nr = note ? note.getBoundingClientRect() : null;
                    return {
                        ok: !!(body && hr && fr && nr && hr.top >= 0 && fr.bottom <= vh && nr.top >= hr.bottom - 1 && nr.bottom <= fr.top + 1),
                        scrollTop: body ? body.scrollTop : null,
                        scrollHeight: body ? body.scrollHeight : null,
                        headerRect: hr ? { top: hr.top, bottom: hr.bottom } : null,
                        footerRect: fr ? { top: fr.top, bottom: fr.bottom } : null,
                        noteRect: nr ? { top: nr.top, bottom: nr.bottom } : null,
                    };
                }"""
            )
            assert scrolled_bottom["ok"], (
                f"Expected #fly-storage-note and pinned header/footer visible when scrolled to bottom: {scrolled_bottom}"
            )
            shot_fly_desktop_secrets = shots_dir / "12b_desktop_deploy_fly_modal_secrets.png"
            take_clean_screenshot(page_alice, shot_fly_desktop_secrets, full_page=False)
            results["screenshots"].append(str(shot_fly_desktop_secrets))

            # Scroll back to top before continuing slug validation checks
            page_alice.evaluate(
                """() => {
                    const body = document.querySelector('#modal-deploy-fly .modal__body');
                    if (body) body.scrollTop = 0;
                }"""
            )

            # Validate invalid Fly app slug handling
            page_alice.fill("#input-fly-app-name", "Bad_Name!")
            page_alice.wait_for_selector("#fly-app-name-error", state="visible", timeout=5000)
            assert page_alice.locator("#btn-copy-fly-redirect").is_disabled(), (
                "Expected #btn-copy-fly-redirect to be disabled on invalid slug"
            )
            assert page_alice.locator("#btn-copy-fly-cli").is_disabled(), (
                "Expected #btn-copy-fly-cli to be disabled on invalid slug"
            )

            # Restore valid slug and close modal
            page_alice.fill("#input-fly-app-name", "family-gifts-2026")
            page_alice.wait_for_selector("#fly-app-name-error", state="hidden", timeout=5000)
            assert not page_alice.locator("#btn-copy-fly-redirect").is_disabled()
            assert not page_alice.locator("#btn-copy-fly-cli").is_disabled()
            page_alice.click("#btn-close-deploy-fly")
            page_alice.wait_for_selector("#modal-deploy-fly[open]", state="hidden", timeout=5000)
            assert page_alice.locator("#modal-deploy-fly").get_attribute("open") is None

            record_pass(
                "1. Unauthenticated Landing Page + Deploy to Fly.io Modal (Desktop)",
                f"Hero illustration naturalWidth>0, #btn-deploy-fly height={deploy_btn_box['height']:.1f}px>=44px, Fly modal previews/secrets/slug-validation verified, 0 errors, 0 overflow",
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
            record_pass(
                "2. Alice Google OAuth2 + PKCE Sign-In",
                f"Signed in as Alice Rivera; PKCE S256 verified ({oauth_server.state.stats['pkce_verified']}x)",
            )

            # ------------------------------------------------------------------
            # 3. Group Creation ("Winter Holiday Circle")
            # ------------------------------------------------------------------
            page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_alice.click("#btn-empty-create-group")
            page_alice.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
            group_desc_text = "Annual family & friends gift exchange"
            page_alice.fill("#input-group-name", "Winter Holiday Circle")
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
            page_alice.wait_for_selector("#active-group-desc", state="visible", timeout=10000)
            assert page_alice.locator("#active-group-desc").inner_text().strip() == group_desc_text
            invite_code = page_alice.locator("#group-invite-code").text_content().strip()
            assert re.match(r"^[A-Z0-9-]{6,}$", invite_code), f"Unexpected invite code: {invite_code!r}"
            group_id = page_alice.locator("#group-select").input_value()
            assert group_id, "Expected active group ID"
            record_pass(
                "3. Group Creation",
                f"Created 'Winter Holiday Circle' with description rendered in group bar (id={group_id}, invite={invite_code})",
            )

            # ------------------------------------------------------------------
            # 4. URL-Only Present Auto-Extraction + Edit + Delete + Surprise Shield
            # ------------------------------------------------------------------
            assert page_alice.locator("#surprise-shield-banner").is_visible()

            # Present #1: OpenGraph + JSON-LD (Ceramic Pour-Over)
            fetch_and_add_present(
                page_alice,
                store_server.product_url("ceramic-pour-over"),
                "Handcrafted Ceramic Pour-Over Coffee Set",
                expect_image=True,
            )

            # Present #2: OpenGraph only (Merino Throw Blanket)
            fetch_and_add_present(
                page_alice,
                store_server.product_url("merino-throw-blanket"),
                "Woven Merino Wool Throw Blanket",
                expect_image=True,
            )

            # Edit Present #2 to test full Edit workflow
            merino_card = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")'
            )
            merino_card.locator('[data-action="edit-present"]').click()
            page_alice.wait_for_selector("#modal-edit-present[open]", state="visible", timeout=10000)
            edited_desc = (
                "Soft herringbone-woven 100% Australian merino wool throw in forest sage & cream — King size preferred."
            )
            page_alice.fill("#edit-present-description", edited_desc)
            page_alice.click("#btn-save-present")
            page_alice.wait_for_selector("#modal-edit-present[open]", state="hidden", timeout=10000)
            page_alice.locator(f'#my-wishlist-grid .present-card__desc:has-text("King size preferred")').wait_for(
                state="visible", timeout=10000
            )

            # Present #3 (temporary): Standard <title> + <meta name="description"> (monogram fallback) -> then Delete
            fetch_and_add_present(
                page_alice,
                store_server.product_url("botanical-print-book"),
                "Field Guide to Pressed Botanicals",
                expect_image=False,
            )
            book_card = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Field Guide to Pressed Botanicals")'
            )
            # Confirm monogram placeholder rendered cleanly
            assert book_card.locator(".present-card__monogram").is_visible()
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

            # Capture Alice's present IDs from the DOM for API checks later
            alice_present_1_id = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")'
            ).get_attribute("data-present-id")
            alice_present_2_id = page_alice.locator(
                '#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")'
            ).get_attribute("data-present-id")
            assert alice_present_1_id and alice_present_2_id

            record_pass(
                "4. URL Auto-Extraction + Edit + Delete + Surprise Shield",
                "Auto-extracted OG+JSON-LD, OG-only, and HTML-fallback presents; edited #2; deleted #3; Surprise Shield visible",
            )

            # ------------------------------------------------------------------
            # 5. Bob signs in via OAuth2 (2nd context), joins group, adds gift, claims Alice's Present #1
            # ------------------------------------------------------------------
            ctx_bob = create_context(browser, {"width": 1440, "height": 900})
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-desktop")

            sign_in_via_google_oauth(page_bob, rust_server.base_url, "bob", "Bob Chen")
            assert oauth_server.state.stats["pkce_verified"] == 2

            page_bob.click("#btn-empty-join-group")
            page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
            page_bob.fill("#input-invite-code", invite_code)
            shot_join_modal = shots_dir / "05_desktop_join_group_modal.png"
            take_clean_screenshot(page_bob, shot_join_modal, full_page=False)
            results["screenshots"].append(str(shot_join_modal))

            page_bob.click("#btn-submit-join")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            # Bob adds his own wish via JSON-LD Product auto-extraction
            fetch_and_add_present(
                page_bob,
                store_server.product_url("mechanical-keyboard"),
                "Walnut Mechanical Keyboard — Tactile",
                expect_image=True,
            )

            # Bob switches to Group Wishlists -> sees Alice's 2 available gifts
            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            alice_sec_bob = page_bob.locator('.recipient-section:has-text("Alice Rivera")')
            alice_sec_bob.wait_for(state="visible", timeout=10000)
            assert alice_sec_bob.locator('.status-badge:has-text("Available")').count() == 2

            # Bob claims Alice's Present #1 (Ceramic Pour-Over)
            pour_over_card_bob = alice_sec_bob.locator(
                f'.present-card[data-present-id="{alice_present_1_id}"]'
            )
            pour_over_card_bob.locator('[data-action="claim"]').click()
            pour_over_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            # Bob checks "Presents I'm Buying"
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            buying_item_bob = page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"]'
            )
            buying_item_bob.wait_for(state="visible", timeout=10000)
            assert "For Alice Rivera" in buying_item_bob.text_content()
            assert "Handcrafted Ceramic Pour-Over Coffee Set" in buying_item_bob.text_content()
            assert_all_visible_images_loaded(page_bob, "bob-my-buying")

            shot_bob_buying = shots_dir / "06_desktop_bob_my_buying.png"
            take_clean_screenshot(page_bob, shot_bob_buying, full_page=True)
            results["screenshots"].append(str(shot_bob_buying))

            record_pass(
                "5. Bob OAuth2 Join + JSON-LD Wish + Claim + Buying List",
                "Bob joined via invite code, added JSON-LD keyboard, claimed Alice's Pour-Over, verified in Buying List",
            )

            # ------------------------------------------------------------------
            # 6. Carol signs in via OAuth2 (3rd context), sees Bob's claim, gets 409 on conflict, claims #2
            # ------------------------------------------------------------------
            ctx_carol = create_context(browser, {"width": 1440, "height": 900})
            page_carol = ctx_carol.new_page()
            err_carol = PageErrorTracker(page_carol, "carol-desktop")

            sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
            assert oauth_server.state.stats["pkce_verified"] == 3

            page_carol.click("#btn-empty-join-group")
            page_carol.fill("#input-invite-code", invite_code)
            page_carol.click("#btn-submit-join")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            page_carol.click("#tab-others-wishlists")
            page_carol.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

            # Carol sees Alice's Present #1 is Claimed by Bob Chen & disabled button
            pour_over_card_carol = page_carol.locator(
                f'.present-card[data-present-id="{alice_present_1_id}"]'
            )
            pour_over_card_carol.locator('.status-badge:has-text("Claimed by Bob Chen")').wait_for(
                state="visible", timeout=10000
            )
            already_btn = pour_over_card_carol.locator('button:has-text("Already claimed")')
            assert already_btn.is_visible() and already_btn.is_disabled(), "Expected disabled Already claimed button"

            # CSRF protection check: direct mutating POST WITHOUT X-Requested-With MUST return 403 csrf_rejected!
            csrf_resp = ctx_carol.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{alice_present_1_id}/claim"
            )
            assert csrf_resp.status == 403, f"Expected HTTP 403 csrf_rejected without X-Requested-With, got {csrf_resp.status}"
            assert csrf_resp.json().get("error") == "csrf_rejected", f"Expected csrf_rejected body, got {csrf_resp.json()}"

            # Anti-double-buying API check: Carol POSTs directly WITH X-Requested-With to claim Bob's item -> MUST be 409 Conflict!
            conflict_resp = ctx_carol.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{alice_present_1_id}/claim",
                headers=CSRF_HEADERS,
            )
            assert conflict_resp.status == 409, (
                f"Expected HTTP 409 Conflict on duplicate claim, got {conflict_resp.status}: {conflict_resp.text()}"
            )

            # Carol claims Alice's Present #2 (Merino Throw Blanket)
            merino_card_carol = page_carol.locator(
                f'.present-card[data-present-id="{alice_present_2_id}"]'
            )
            merino_card_carol.locator('[data-action="claim"]').click()
            merino_card_carol.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )
            assert_all_visible_images_loaded(page_carol, "carol-group-wishlists")
            assert_no_horizontal_overflow(page_carol, "carol-group-wishlists")

            shot_carol_group = shots_dir / "07_desktop_carol_group_wishlists.png"
            take_clean_screenshot(page_carol, shot_carol_group, full_page=True)
            results["screenshots"].append(str(shot_carol_group))

            # Bob reloads Group Wishlists -> sees Merino Throw is Claimed by Carol Patel!
            page_bob.reload(wait_until="networkidle")
            page_bob.click("#tab-others-wishlists")
            merino_card_bob = page_bob.locator(
                f'.present-card[data-present-id="{alice_present_2_id}"]'
            )
            merino_card_bob.locator('.status-badge:has-text("Claimed by Carol Patel")').wait_for(
                state="visible", timeout=10000
            )

            record_pass(
                "6. Carol Coordination + Anti-Double-Buying (UI + API 409)",
                "Carol saw 'Claimed by Bob Chen' (disabled), direct API claim returned HTTP 409 Conflict, Carol claimed #2, Bob saw 'Claimed by Carol Patel'",
            )

            # ------------------------------------------------------------------
            # 7. STRICT RECIPIENT BLINDNESS PROOF (Network JSON + DOM + Oracle Resistance)
            # ------------------------------------------------------------------
            intercepted_wishlist_json: list[dict[str, Any]] = []

            def capture_alice_wishlist(resp: Any) -> None:
                if f"/api/groups/{group_id}/my-wishlist" in resp.url and resp.status == 200:
                    intercepted_wishlist_json.append(resp.json())

            page_alice.on("response", capture_alice_wishlist)
            page_alice.reload(wait_until="networkidle")
            page_alice.wait_for_selector("#my-wishlist-grid .present-card", state="visible", timeout=10000)

            assert len(intercepted_wishlist_json) >= 1, "Failed to intercept GET /my-wishlist response"
            payload = intercepted_wishlist_json[-1]
            assert len(payload.get("presents", [])) == 2
            leaked = find_forbidden_keys(payload)
            assert not leaked, f"PRIVACY VIOLATION! Leaked buyer/claim keys in my-wishlist API: {leaked}"

            # Check rendered DOM inside Alice's My Wishlist panel
            my_wishlist_text = page_alice.locator("#my-wishlist-grid").inner_text()
            for forbidden_word in ("Bob", "Carol", "Claimed", "Purchased", "buying"):
                assert forbidden_word.lower() not in my_wishlist_text.lower(), (
                    f"PRIVACY VIOLATION! Found {forbidden_word!r} in Alice's wishlist DOM: {my_wishlist_text}"
                )

            # Oracle resistance check: Alice adds a fresh unclaimed wish, then directly POSTs claim on BOTH
            # her claimed present (#1) AND her unclaimed present (#temp) -> BOTH must return identical 403!
            create_temp = ctx_alice.request.post(
                f"{rust_server.base_url}/api/groups/{group_id}/presents",
                data=json.dumps({
                    "name": "Oracle Resistance Test Book",
                    "description": "Unclaimed wish for oracle resistance check",
                    "url": store_server.product_url("botanical-print-book"),
                    "image_url": "",
                }),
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
            assert oracle_claimed.status == 403, f"Expected 403 on claimed self-claim, got {oracle_claimed.status}"
            assert oracle_unclaimed.status == 403, f"Expected 403 on unclaimed self-claim, got {oracle_unclaimed.status}"
            assert oracle_claimed.json() == oracle_unclaimed.json(), (
                f"ORACLE LEAK! Claimed vs unclaimed self-claim responses differ: "
                f"{oracle_claimed.json()} vs {oracle_unclaimed.json()}"
            )

            # Clean up temporary oracle test present
            del_temp = ctx_alice.request.delete(
                f"{rust_server.base_url}/api/groups/{group_id}/presents/{unclaimed_id}",
                headers=CSRF_HEADERS,
            )
            assert del_temp.status == 204
            page_alice.reload(wait_until="networkidle")

            record_pass(
                "7. Strict Recipient Blindness (API + DOM + Oracle Resistance)",
                f"0 forbidden keys in /my-wishlist JSON; 0 buyer text in DOM; self-claim on claimed & unclaimed both returned identical HTTP 403 {oracle_claimed.json()}",
            )

            # ------------------------------------------------------------------
            # 8. Presents I'm Buying: Purchase & Unclaim Re-claim Flow
            # ------------------------------------------------------------------
            # Bob marks Alice's Ceramic Pour-Over as Purchased
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            purchase_btn = page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"] [data-action="toggle-purchase"]'
            )
            purchase_btn.click()
            page_bob.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_1_id}"] [data-action="toggle-purchase"][aria-pressed="true"]'
            ).wait_for(state="visible", timeout=10000)
            assert "1 purchased" in page_bob.locator("#my-buying-stats").inner_text()

            # Verify Alice STILL sees zero purchase/buyer info
            alice_after_purchase = ctx_alice.request.get(
                f"{rust_server.base_url}/api/groups/{group_id}/my-wishlist"
            ).json()
            assert not find_forbidden_keys(alice_after_purchase)

            # Carol releases her claim on Alice's Merino Throw Blanket
            page_carol.click("#tab-my-buying")
            page_carol.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            page_carol.locator(
                f'#my-buying-list .buying-item[data-present-id="{alice_present_2_id}"] [data-action="unclaim"]'
            ).click()
            page_carol.locator('#my-buying-list:has-text("Your shopping list is empty")').wait_for(
                state="visible", timeout=10000
            )

            # Bob reloads Group Wishlists -> sees Merino Throw is Available again and claims it!
            page_bob.reload(wait_until="networkidle")
            page_bob.click("#tab-others-wishlists")
            merino_card_bob = page_bob.locator(
                f'.present-card[data-present-id="{alice_present_2_id}"]'
            )
            merino_card_bob.locator('.status-badge:has-text("Available")').wait_for(
                state="visible", timeout=10000
            )
            merino_card_bob.locator('[data-action="claim"]').click()
            merino_card_bob.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                state="visible", timeout=10000
            )

            record_pass(
                "8. Buying List Purchase + Unclaim + Re-Claim Flow",
                "Bob marked #1 Purchased (Alice still blind); Carol unclaimed #2; Bob saw #2 Available and claimed it",
            )

            # ------------------------------------------------------------------
            # 9. Plain-File Disk Persistence & Full Rust Server Restart Proof
            # ------------------------------------------------------------------
            expected_counts = {
                "users": 3,
                "groups": 1,
                "presents": 3,  # Alice's 2 + Bob's 1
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

            # KILL the Rust server process and start a brand-new process on same DATA_DIR!
            old_pid = rust_server.proc.pid if rust_server.proc else None
            rust_server.restart()
            new_pid = rust_server.proc.pid if rust_server.proc else None
            assert old_pid != new_pid, "Expected a brand-new OS process after server restart"

            # Reload Bob's browser -> verify session, group, 2 claimed items (1 purchased) persisted!
            page_bob.reload(wait_until="networkidle")
            page_bob.wait_for_function(
                """() => document.getElementById('user-profile-name')?.textContent?.trim() === 'Bob Chen'""",
                timeout=10000,
            )
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            assert page_bob.locator("#my-buying-list .buying-item").count() == 2
            assert "2 gifts committed · 1 purchased" in page_bob.locator("#my-buying-stats").inner_text()

            # Reload Alice's browser -> verify session, 2 presents, and strict blindness persisted!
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
            assert page_alice.locator("#active-group-desc").inner_text().strip() == group_desc_text
            assert page_alice.locator("#my-wishlist-grid .present-card").count() == 2
            assert post_restart_wishlist and not find_forbidden_keys(post_restart_wishlist[-1])

            record_pass(
                "9. Plain-File Persistence & Full Server Restart",
                f"Verified human-readable JSON in users/groups/presents/sessions; restarted Rust PID {old_pid}->{new_pid}; sessions, group description, claims, purchases & blindness intact",
            )

            # ------------------------------------------------------------------
            # 10. Responsive (Mobile 390x844), Keyboard Accessibility & Zero Errors
            # ------------------------------------------------------------------
            # Keyboard tab navigation on desktop
            page_bob.focus("#tab-my-wishlist")
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-others-wishlists").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("ArrowRight")
            assert page_bob.locator("#tab-my-buying").get_attribute("aria-selected") == "true"
            page_bob.keyboard.press("Home")
            assert page_bob.locator("#tab-my-wishlist").get_attribute("aria-selected") == "true"

            # Mobile viewport (390x844) checks across Sign-In + all 3 workspace views
            ctx_mobile_anon = create_context(browser, {"width": 390, "height": 844})
            page_mobile_anon = ctx_mobile_anon.new_page()
            err_mobile_anon = PageErrorTracker(page_mobile_anon, "mobile-anon")
            page_mobile_anon.goto(rust_server.base_url, wait_until="networkidle")
            page_mobile_anon.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
            page_mobile_anon.wait_for_selector("#btn-deploy-fly", state="visible", timeout=10000)
            mobile_deploy_box = page_mobile_anon.locator("#btn-deploy-fly").bounding_box()
            assert mobile_deploy_box is not None and mobile_deploy_box["height"] >= 44, (
                f"Expected mobile #btn-deploy-fly height >= 44px, got {mobile_deploy_box}"
            )
            assert_no_horizontal_overflow(page_mobile_anon, "mobile-landing")
            assert_all_visible_images_loaded(page_mobile_anon, "mobile-landing")
            shot_m_land = shots_dir / "08_mobile_landing.png"
            take_clean_screenshot(page_mobile_anon, shot_m_land, full_page=True)
            results["screenshots"].append(str(shot_m_land))

            # Open Deploy to Fly.io modal on mobile (390x844), assert zero overflow & clean control fit
            with page_mobile_anon.expect_response(
                lambda r: r.url.endswith("/api/deploy/fly-info") and r.status == 200,
                timeout=10000,
            ):
                page_mobile_anon.click("#btn-deploy-fly")
            page_mobile_anon.wait_for_selector("#modal-deploy-fly[open]", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_mobile_anon, "mobile-deploy-fly-modal")
            modal_fit = page_mobile_anon.evaluate(
                """() => {
                    const modal = document.getElementById('modal-deploy-fly');
                    if (!modal) return { ok: false, reason: 'missing modal' };
                    const vw = document.documentElement.clientWidth;
                    const vh = window.innerHeight;
                    const rect = modal.getBoundingClientRect();
                    const header = modal.querySelector('.modal__header');
                    const footer = modal.querySelector('.modal__footer');
                    const hr = header ? header.getBoundingClientRect() : null;
                    const fr = footer ? footer.getBoundingClientRect() : null;
                    const controls = [
                        '#btn-fly-github-deploy',
                        '#input-fly-app-name',
                        '#select-fly-region',
                        '#btn-copy-fly-redirect',
                        '#btn-copy-fly-cli',
                        '#btn-close-deploy-fly',
                    ];
                    const overflowing = [];
                    for (const sel of controls) {
                        const el = document.querySelector(sel);
                        if (!el) {
                            overflowing.push({ sel, reason: 'missing' });
                            continue;
                        }
                        const r = el.getBoundingClientRect();
                        if (r.left < -1 || r.right > vw + 1) {
                            overflowing.push({ sel, left: r.left, right: r.right, vw });
                        }
                    }
                    const codeBoxes = Array.from(modal.querySelectorAll('.fly-code-box')).map((cb) => ({
                        id: cb.id,
                        scrollWidth: cb.scrollWidth,
                        clientWidth: cb.clientWidth,
                        overflows: cb.scrollWidth > cb.clientWidth + 1,
                    }));
                    const codeBoxesOk = codeBoxes.length >= 2 && codeBoxes.every((c) => !c.overflows);
                    const pinnedOk = !!(hr && fr && hr.top >= 0 && fr.bottom <= vh + 1);
                    return {
                        ok: rect.left >= -1 && rect.right <= vw + 1 && modal.scrollWidth <= modal.clientWidth + 1 && overflowing.length === 0 && codeBoxesOk && pinnedOk,
                        modalRect: { left: rect.left, right: rect.right, width: rect.width },
                        modalScrollWidth: modal.scrollWidth,
                        modalClientWidth: modal.clientWidth,
                        vw,
                        vh,
                        pinnedOk,
                        headerRect: hr ? { top: hr.top, bottom: hr.bottom } : null,
                        footerRect: fr ? { top: fr.top, bottom: fr.bottom } : null,
                        codeBoxes,
                        overflowing,
                    };
                }"""
            )
            assert modal_fit["ok"], f"Mobile Fly.io modal controls/code-boxes overflow or unpinned: {modal_fit}"
            shot_m_fly = shots_dir / "13_mobile_deploy_fly_modal.png"
            take_clean_screenshot(page_mobile_anon, shot_m_fly, full_page=False)
            results["screenshots"].append(str(shot_m_fly))

            page_mobile_anon.click("#btn-close-deploy-fly")
            page_mobile_anon.wait_for_selector("#modal-deploy-fly[open]", state="hidden", timeout=5000)
            assert page_mobile_anon.locator("#modal-deploy-fly").get_attribute("open") is None

            # Sign in as Bob on Mobile (390x844) and inspect all 3 tabs
            sign_in_via_google_oauth(page_mobile_anon, rust_server.base_url, "bob", "Bob Chen")
            page_mobile_anon.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_mobile_anon, "mobile-my-wishlist")
            assert_all_visible_images_loaded(page_mobile_anon, "mobile-my-wishlist")
            shot_m_wish = shots_dir / "09_mobile_my_wishlist.png"
            take_clean_screenshot(page_mobile_anon, shot_m_wish, full_page=True)
            results["screenshots"].append(str(shot_m_wish))

            page_mobile_anon.click("#tab-others-wishlists")
            page_mobile_anon.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_mobile_anon, "mobile-group-wishlists")
            assert_all_visible_images_loaded(page_mobile_anon, "mobile-group-wishlists")
            shot_m_group = shots_dir / "10_mobile_group_wishlists.png"
            take_clean_screenshot(page_mobile_anon, shot_m_group, full_page=True)
            results["screenshots"].append(str(shot_m_group))

            page_mobile_anon.click("#tab-my-buying")
            page_mobile_anon.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_mobile_anon, "mobile-my-buying")
            assert_all_visible_images_loaded(page_mobile_anon, "mobile-my-buying")
            shot_m_buy = shots_dir / "11_mobile_my_buying.png"
            take_clean_screenshot(page_mobile_anon, shot_m_buy, full_page=True)
            results["screenshots"].append(str(shot_m_buy))

            # Verify zero console/page/asset errors across ALL 4 browser contexts
            for tracker in (err_alice, err_bob, err_carol, err_mobile_anon):
                tracker.assert_clean()

            record_pass(
                "10. Responsive (1440x900 & 390x844) + Mobile Fly.io Modal + Keyboard A11y + Zero Errors",
                f"Zero horizontal overflow, mobile #btn-deploy-fly height={mobile_deploy_box['height']:.1f}px>=44px, mobile Fly modal fits cleanly, zero broken images, zero console/page errors",
            )

            browser.close()
    finally:
        rust_server.stop()
        oauth_server.stop()
        store_server.stop()
        tmp_dir.cleanup()

    report_path = PROOFS_DIR / "e2e_test_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def test_e2e_full() -> None:
    """Pytest entrypoint."""
    res = run_e2e_suite()
    assert len(res["checks"]) == 10
    assert all(c["status"] == "PASS" for c in res["checks"])


if __name__ == "__main__":
    print("=== Running Full Playwright E2E Test Suite (A Present For All) ===", flush=True)
    try:
        summary = run_e2e_suite()
        print(
            f"\nALL {len(summary['checks'])}/10 E2E SUITES PASSED! Report -> {PROOFS_DIR / 'e2e_test_report.json'}",
            flush=True,
        )
    except Exception:
        traceback.print_exc()
        sys.exit(1)
