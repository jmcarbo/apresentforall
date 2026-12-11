"""
Comprehensive Playwright E2E Test Suite for Safe Group Deletion (PR #5).

Exercises the REAL compiled Rust server against:
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (mock_google_oauth.py)
  - Local Boutique Product Store Server (mock_store_server.py)
  - Real plain-file JSON persistence on disk (groups, presents, budgets) + full server restart
  - Two independent user browser contexts (Alice Rivera = Organizer, Bob Chen = Non-Organizer)
  - Strict verification of:
      1. Multi-Circle Setup ("Winter Holiday Circle" target + "Summer Birthdays" control)
      2. Rich Circle State (Subgroup, Non-Login Child, Personal/Shared/Child Wishes, Private Budgets, Claims)
      3. Non-Organizer Safety Guard (Bob: 0 delete button in DOM, read-only note, API 403 on preview & delete)
      4. Organizer Impact Preview + Surprise Shield Non-Interference + Multi-Step Confirmation
         (visible_other_claims_count=1 strictly excluding Bob's 2 secret claims on Alice & Rivera Household;
          confirm button disabled until exact name AND ack checkbox; wrong confirm_name -> 400; missing CSRF -> 403)
      5. Responsive (1440x900 & 390x844) + Fitts's Law (>= 44px) + WCAG AA/AAA Contrast + 0px Overflow
      6. Safe Atomic Deletion + Plain-File Disk Wipe + Cross-Group Isolation + Full Server Restart
      7. Peer 404 Recovery (Bob gracefully lands on #empty-groups-view with organizer-removed toast)
      8. Deleting the Last Circle -> Smooth Empty Onboarding & localStorage cleanup

Run directly:
  python3 tests/e2e/test_safe_group_deletion.py
"""

from __future__ import annotations

import json
import math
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
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer
from test_family_photos import make_landscape, upload as upload_photo

CSRF_HEADERS = {"X-Requested-With": "fetch"}

FORBIDDEN_DELETE_RESPONSE_SUBSTRINGS = (
    "claim",
    "buyer",
    "purchased",
)


# ---------------------------------------------------------------------------
# Helpers: Contrast, Fitts, Metadata Fetch & Privacy Scanning
# ---------------------------------------------------------------------------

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


def measure_contrast(page: Page, selector: str, label: str) -> dict[str, Any]:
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
            bgLayers.push('rgb(250, 247, 242)');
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
    assert raw is not None, f"Selector not found for contrast check ({label}): {selector}"
    eff_bg: tuple[float, float, float] = (250.0, 247.0, 242.0)
    for layer_str in reversed(raw["bgLayers"]):
        eff_bg = _composite_over(_parse_rgba(layer_str), eff_bg)
    eff_fg = _composite_over(_parse_rgba(raw["color"]), eff_bg)
    ratio = contrast_ratio(eff_fg, eff_bg)
    fs = raw["fontSize"]
    is_large = fs >= 24.0 or (fs >= 18.66 and int(raw["fontWeight"]) >= 700)
    aa = 3.0 if is_large else 4.5
    aaa = 4.5 if is_large else 7.0
    grade = "AAA" if ratio >= aaa else ("AA" if ratio >= aa else "FAIL")
    return {
        "label": label,
        "selector": selector,
        "contrast_ratio": ratio,
        "wcag_grade": grade,
        "wcag_pass": ratio >= aa,
        "font_size_px": round(fs, 1),
    }


def measure_height(page: Page, selector: str) -> float:
    box = page.locator(selector).bounding_box()
    assert box is not None, f"Element {selector} has no bounding box (not visible)"
    return round(float(box["height"]), 1)


def scan_json_for_forbidden_substrings(obj: Any, path: str = "$") -> list[str]:
    """Scan all keys and string values for claim/buyer/purchased leak indicators."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            cur = f"{path}.{k}"
            if any(sub in kl for sub in FORBIDDEN_DELETE_RESPONSE_SUBSTRINGS):
                hits.append(f"key:{cur}")
            hits.extend(scan_json_for_forbidden_substrings(v, cur))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(scan_json_for_forbidden_substrings(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        vl = obj.lower()
        if any(sub in vl for sub in FORBIDDEN_DELETE_RESPONSE_SUBSTRINGS):
            hits.append(f"val:{path}={obj!r}")
    return hits


def fetch_and_add_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expected_price: str | None = None,
) -> str:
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
    if expected_price is not None:
        assert page.input_value("#input-present-price").strip() == expected_price
    page.click("#btn-add-present")
    card = page.locator(f'#my-wishlist-grid .present-card:has-text("{expected_name}")')
    card.wait_for(state="visible", timeout=10000)
    pid = card.get_attribute("data-present-id")
    assert pid
    return pid


def fetch_and_submit_target_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expected_price: str | None = None,
) -> None:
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
        assert page.input_value("#input-target-present-price").strip() == expected_price
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)


def create_circle(page: Page, name: str, description: str, first_circle: bool = False) -> tuple[str, str]:
    trigger = "#btn-empty-create-group" if first_circle else "#btn-new-group"
    page.click(trigger)
    page.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
    page.fill("#input-group-name", name)
    page.select_option("#select-group-currency", "EUR")
    page.fill("#input-group-desc", description)
    page.click("#btn-submit-group")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    page.wait_for_function(
        """(expected) => document.getElementById('active-group-name')?.textContent?.trim() === expected""",
        arg=name,
        timeout=10000,
    )
    gid = page.locator("#group-select").input_value()
    invite = page.locator("#group-invite-code").inner_text().strip()
    assert gid and invite
    return gid, invite


class SafeDeletionErrorTracker(PageErrorTracker):
    """PageErrorTracker that can temporarily allow expected HTTP 404 resource log during peer-404 recovery."""

    def __init__(self, page: Page, label: str = "page") -> None:
        self.allow_expected_404 = False
        super().__init__(page, label)

    def assert_clean_allowing_peer_404(self) -> None:
        filtered_console = [
            err
            for err in self.console_errors
            if not (self.allow_expected_404 and "status of 404" in err)
        ]
        problems = filtered_console + self.page_errors + self.failed_assets
        assert not problems, "Browser errors detected:\n" + "\n".join(problems)


def run_safe_group_deletion_suite() -> dict[str, Any]:
    results: dict[str, Any] = {"tests": [], "passed": 0, "failed": 0}

    def record_pass(name: str, detail: str) -> None:
        results["tests"].append({"name": name, "status": "PASS", "detail": detail})
        results["passed"] += 1
        print(f"  [PASS] {name} — {detail}")

    with tempfile.TemporaryDirectory(prefix="apfa_safe_delete_e2e_") as tmp:
        data_dir = Path(tmp) / "data"
        oauth_server = MockGoogleOAuthServer().start()
        store_server = MockStoreServer().start()
        rust_server = RustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth_server.auth_url,
            oauth_token_url=oauth_server.token_url,
            oauth_userinfo_url=oauth_server.userinfo_url,
        ).start()

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)

                # ==============================================================
                # 1. Multi-Circle Setup (Alice creates 2 circles; Bob joins target)
                # ==============================================================
                ctx_alice = create_context(browser, {"width": 1440, "height": 900})
                page_alice = ctx_alice.new_page()
                err_alice = SafeDeletionErrorTracker(page_alice, "alice-desktop")

                sign_in_via_google_oauth(page_alice, rust_server.base_url, "alice", "Alice Rivera")
                assert oauth_server.state.stats["pkce_verified"] == 1
                if page_alice.locator("#cookie-banner").is_visible():
                    with page_alice.expect_response(
                        lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                        timeout=10000,
                    ):
                        page_alice.click("#btn-cookie-accept")
                    page_alice.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

                winter_id, winter_invite = create_circle(
                    page_alice,
                    "Winter Holiday Circle",
                    "Annual family & friends holiday gift exchange",
                    first_circle=True,
                )
                summer_id, _summer_invite = create_circle(
                    page_alice,
                    "Summer Birthdays",
                    "Control circle — must stay 100% intact after deleting Winter Holiday Circle",
                    first_circle=False,
                )
                # Add a wish to Summer Birthdays control circle to verify strict cross-group disk isolation
                summer_present_id = fetch_and_add_present(
                    page_alice,
                    store_server.product_url("merino-throw-blanket"),
                    "Woven Merino Wool Throw Blanket",
                    expected_price="95.00",
                )

                # Switch Alice back to Winter Holiday Circle
                page_alice.select_option("#group-select", winter_id)
                page_alice.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle'""",
                    timeout=10000,
                )

                # Bob signs in via Google OAuth2 + PKCE and joins Winter Holiday Circle
                ctx_bob = create_context(browser, {"width": 1440, "height": 900})
                page_bob = ctx_bob.new_page()
                err_bob = SafeDeletionErrorTracker(page_bob, "bob-desktop")

                sign_in_via_google_oauth(page_bob, rust_server.base_url, "bob", "Bob Chen")
                assert oauth_server.state.stats["pkce_verified"] == 2
                if page_bob.locator("#cookie-banner").is_visible():
                    with page_bob.expect_response(
                        lambda r: r.url.endswith("/api/compliance/consent") and r.status == 200,
                        timeout=10000,
                    ):
                        page_bob.click("#btn-cookie-accept")
                    page_bob.wait_for_selector("#cookie-banner", state="hidden", timeout=10000)

                page_bob.click("#btn-empty-join-group")
                page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
                page_bob.fill("#input-invite-code", winter_invite)
                page_bob.click("#btn-submit-join")
                page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                page_bob.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle'""",
                    timeout=10000,
                )

                record_pass(
                    "1. Multi-Circle Setup (Alice 2 Circles + Bob Join)",
                    f"Winter={winter_id}, Summer={summer_id} (control wish={summer_present_id}), Bob joined Winter",
                )

                # ==============================================================
                # 2. Rich Circle State (Subgroup, Child Leo, Wishes, Budgets, Claims)
                # ==============================================================
                # Alice creates subgroup "The Rivera Household", child "Leo Rivera", assigns herself
                page_alice.reload(wait_until="networkidle")
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)

                page_alice.click("#btn-new-subgroup")
                page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
                page_alice.fill("#input-subgroup-name", "The Rivera Household")
                page_alice.fill("#input-subgroup-desc", "Alice & Leo Rivera")
                page_alice.click("#btn-save-subgroup")
                page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)
                rivera_card = page_alice.locator('#subgroups-grid .subgroup-card:has-text("The Rivera Household")')
                rivera_card.wait_for(state="visible", timeout=10000)
                rivera_sg_id = rivera_card.get_attribute("data-subgroup-id")
                assert rivera_sg_id
                photo_url = upload_photo(
                    page_alice, rivera_card.locator(".avatar-trigger"), make_landscape(Path(tmp) / "family.png")
                )
                photo_id = photo_url.rsplit("/", 1)[-1]
                [photo_file] = (data_dir / "avatars").glob(f"{photo_id}.*")

                # Non-login child Leo Rivera (no email) in The Rivera Household
                page_alice.click("#btn-add-managed-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
                page_alice.fill("#input-person-name", "Leo Rivera")
                page_alice.fill("#input-person-email", "")
                page_alice.fill("#input-person-notes", "Age 6 · loves wooden trains")
                page_alice.select_option("#select-person-subgroup", rivera_sg_id)
                page_alice.click("#btn-save-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
                leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
                leo_row.wait_for(state="visible", timeout=10000)

                # Assign Alice Rivera to The Rivera Household
                alice_sg_select = page_alice.locator(
                    '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
                )
                alice_sg_select.select_option(rivera_sg_id)
                page_alice.locator(
                    '#subgroups-grid .subgroup-card:has-text("The Rivera Household") .member-chip:has-text("Alice Rivera")'
                ).wait_for(state="visible", timeout=10000)

                # Add Leo's train set (€42.50) and Rivera Household's board game (€55.00)
                leo_row.locator('[data-action="add-for-target"]').click()
                fetch_and_submit_target_present(
                    page_alice,
                    store_server.product_url("wooden-train-set"),
                    "Nordic Beechwood Train Set",
                    expected_price="42.50",
                )

                rivera_card.locator('[data-action="add-for-target"]').click()
                fetch_and_submit_target_present(
                    page_alice,
                    store_server.product_url("board-game-bundle"),
                    "Fireside Family Board Game Trio",
                    expected_price="55.00",
                )

                # Add Alice's personal wish (€68.00)
                page_alice.click("#tab-my-wishlist")
                page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)
                alice_personal_id = fetch_and_add_present(
                    page_alice,
                    store_server.product_url("ceramic-pour-over"),
                    "Handcrafted Ceramic Pour-Over Coffee Set",
                    expected_price="68.00",
                )

                # Bob adds his priced wish (€145.00)
                bob_keyboard_id = fetch_and_add_present(
                    page_bob,
                    store_server.product_url("mechanical-keyboard"),
                    "Walnut Mechanical Keyboard — Tactile",
                    expected_price="145.00",
                )

                # Bob reloads Group Wishlists -> claims Alice's personal (€68), Rivera shared (€55), AND Leo's train (€42.50)
                page_bob.reload(wait_until="networkidle")
                page_bob.click("#tab-others-wishlists")
                page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)

                for title in (
                    "Handcrafted Ceramic Pour-Over Coffee Set",
                    "Fireside Family Board Game Trio",
                    "Nordic Beechwood Train Set",
                ):
                    card = page_bob.locator(f'#others-wishlists-container .present-card:has-text("{title}")')
                    card.wait_for(state="visible", timeout=10000)
                    card.locator('[data-action="claim"]').click()
                    card.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                        state="visible", timeout=10000
                    )

                # Bob sets private budgets: €250.00 total, €150.00 Rivera Household
                page_bob.click("#tab-my-buying")
                page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
                page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
                page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
                page_bob.fill("#input-total-budget", "250.00")
                page_bob.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
                page_bob.click("#btn-save-budgets")
                page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)
                page_bob.wait_for_selector("#btn-edit-budgets", state="visible", timeout=10000)

                # Alice reloads Group Wishlists -> claims Bob's mechanical keyboard (€145.00)
                page_alice.reload(wait_until="networkidle")
                page_alice.click("#tab-others-wishlists")
                page_alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
                kb_card_alice = page_alice.locator(
                    f'#others-wishlists-container .present-card[data-present-id="{bob_keyboard_id}"]'
                )
                kb_card_alice.wait_for(state="visible", timeout=10000)
                kb_card_alice.locator('[data-action="claim"]').click()
                kb_card_alice.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                    state="visible", timeout=10000
                )

                assert_all_visible_images_loaded(page_alice, "alice-rich-state")
                assert_all_visible_images_loaded(page_bob, "bob-rich-state")
                record_pass(
                    "2. Rich Circle State",
                    f"1 subgroup ({rivera_sg_id}), 1 child (Leo), 4 wishes (€68/€55/€42.50/€145), Bob budgets €250/€150, 4 claims (3 Bob + 1 Alice)",
                )

                # ==============================================================
                # 3. Non-Organizer Safety Guard (Bob)
                # ==============================================================
                page_bob.click("#tab-people-families")
                page_bob.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
                assert page_bob.locator("#btn-open-delete-group").count() == 0, (
                    "SAFETY VIOLATION: Non-organizer Bob rendered #btn-open-delete-group in DOM!"
                )
                non_creator_note = page_bob.locator("#danger-zone-non-creator-note")
                non_creator_note.wait_for(state="visible", timeout=10000)
                note_text = non_creator_note.inner_text().strip()
                expected_note = "Only the circle creator (Alice Rivera) can permanently delete this circle."
                assert expected_note in note_text, (
                    f"Expected non-creator note {expected_note!r}, got {note_text!r}"
                )

                # Direct API checks by Bob -> BOTH must return HTTP 403
                bob_preview_resp = ctx_bob.request.get(
                    f"{rust_server.base_url}/api/groups/{winter_id}/delete-preview"
                )
                assert bob_preview_resp.status == 403, (
                    f"Expected 403 on Bob GET /delete-preview, got {bob_preview_resp.status}: {bob_preview_resp.text()}"
                )

                bob_delete_resp = ctx_bob.request.delete(
                    f"{rust_server.base_url}/api/groups/{winter_id}",
                    data=json.dumps({"confirm_name": "Winter Holiday Circle"}),
                    headers={"Content-Type": "application/json", **CSRF_HEADERS},
                )
                assert bob_delete_resp.status == 403, (
                    f"Expected 403 on Bob DELETE /groups/:id, got {bob_delete_resp.status}: {bob_delete_resp.text()}"
                )

                # Switch Bob back to Shopping & Budgets so Bob is actively viewing his claimed gifts when Alice deletes!
                page_bob.click("#tab-my-buying")
                page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)

                record_pass(
                    "3. Non-Organizer Safety Guard (Bob)",
                    "0 delete button in DOM, read-only organizer note visible, API GET /delete-preview=403 & DELETE=403",
                )

                # ==============================================================
                # 4. Organizer Impact Preview + Surprise Shield Non-Interference + Multi-Step Confirmation
                # ==============================================================
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
                page_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)

                # Intercept GET /api/groups/:id/delete-preview
                preview_payloads: list[dict[str, Any]] = []

                def on_alice_resp(resp: Any) -> None:
                    if resp.url.endswith(f"/api/groups/{winter_id}/delete-preview") and resp.request.method == "GET":
                        if resp.status == 200:
                            preview_payloads.append(resp.json())

                page_alice.on("response", on_alice_resp)

                # Measure Danger Zone trigger height before opening modal
                open_btn_h_desktop = measure_height(page_alice, "#btn-open-delete-group")
                assert open_btn_h_desktop >= 44.0, f"#btn-open-delete-group height {open_btn_h_desktop}px < 44px"

                page_alice.click("#btn-open-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
                page_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)

                assert preview_payloads, "Failed to intercept GET /api/groups/:id/delete-preview"
                preview = preview_payloads[-1]["preview"]
                assert preview["member_count"] == 2, f"Expected member_count=2, got {preview}"
                assert preview["managed_person_count"] == 1, f"Expected managed_person_count=1, got {preview}"
                assert preview["subgroup_count"] == 1, f"Expected subgroup_count=1, got {preview}"
                assert preview["present_count"] == 4, f"Expected present_count=4, got {preview}"
                assert preview["my_active_claims_count"] == 1, f"Expected my_active_claims_count=1, got {preview}"
                assert preview["visible_other_claims_count"] == 1, (
                    f"SURPRISE SHIELD VIOLATION in delete-preview! Expected visible_other_claims_count=1 "
                    f"(ONLY Leo's train set, excluding Bob's 2 secret claims on Alice & Rivera Household), got {preview}"
                )

                # Verify DOM displays impact numbers, amber warning, and Surprise Shield note
                impact_text = page_alice.locator("#delete-group-impact-grid").inner_text()
                for token in ("2", "Members", "1", "Non-Login People", "Families / Subgroups", "4", "Total Wishes"):
                    assert token in impact_text, f"Missing {token!r} in impact grid: {impact_text!r}"

                warning_el = page_alice.locator("#delete-group-claims-warning")
                assert warning_el.is_visible(), "Expected #delete-group-claims-warning to be visible"
                warning_text = warning_el.inner_text()
                assert "1 active gift commitment" in warning_text
                assert "1 gift" in warning_text and "other members/kids" in warning_text and "currently claimed" in warning_text

                shield_note = page_alice.locator("#delete-group-surprise-note")
                assert shield_note.is_visible()
                assert "Claims on your own wishes are never shown here." in shield_note.inner_text()

                # Multi-step confirmation gating assertions
                confirm_btn = page_alice.locator("#btn-confirm-delete-group")
                confirm_input = page_alice.locator("#input-delete-group-confirm")
                ack_checkbox = page_alice.locator("#input-delete-group-ack")

                assert confirm_btn.is_disabled(), "Confirm button MUST be disabled initially"

                confirm_input.fill("Wrong Circle")
                assert confirm_btn.is_disabled(), "Confirm button MUST stay disabled with wrong circle name"

                ack_checkbox.check()
                assert confirm_btn.is_disabled(), "Confirm button MUST stay disabled with wrong name + checkbox ticked"

                ack_checkbox.uncheck()
                confirm_input.fill("Winter Holiday Circle")
                assert confirm_btn.is_disabled(), (
                    "Confirm button MUST stay disabled with exact name BEFORE checking #input-delete-group-ack"
                )

                ack_checkbox.check()
                assert confirm_btn.is_enabled(), (
                    "Confirm button MUST become enabled when exact name AND checkbox are both satisfied"
                )

                # Direct API negative tests for Alice:
                # 1) Wrong confirm_name -> 400
                wrong_name_resp = ctx_alice.request.delete(
                    f"{rust_server.base_url}/api/groups/{winter_id}",
                    data=json.dumps({"confirm_name": "Wrong Circle"}),
                    headers={"Content-Type": "application/json", **CSRF_HEADERS},
                )
                assert wrong_name_resp.status == 400, (
                    f"Expected 400 on wrong confirm_name, got {wrong_name_resp.status}: {wrong_name_resp.text()}"
                )

                # 2) Missing X-Requested-With -> 403 csrf_rejected
                csrf_resp = ctx_alice.request.delete(
                    f"{rust_server.base_url}/api/groups/{winter_id}",
                    data=json.dumps({"confirm_name": "Winter Holiday Circle"}),
                    headers={"Content-Type": "application/json"},
                )
                assert csrf_resp.status == 403 and csrf_resp.json().get("error") == "csrf_rejected", (
                    f"Expected 403 csrf_rejected without X-Requested-With, got {csrf_resp.status}: {csrf_resp.text()}"
                )

                record_pass(
                    "4. Organizer Impact Preview + Surprise Shield Non-Interference + Multi-Step Confirmation",
                    "preview=(2 members, 1 child, 1 subgroup, 4 wishes, my_claims=1, visible_other_claims=1 excluding 2 secret Alice/Rivera claims); gating verified; API wrong_name=400 & CSRF=403",
                )

                # ==============================================================
                # 5. Responsive (1440x900 & 390x844) + Fitts's Law (>= 44px) + WCAG AA/AAA
                # ==============================================================
                desktop_heights = {
                    "#btn-open-delete-group": open_btn_h_desktop,
                    "#btn-confirm-delete-group": measure_height(page_alice, "#btn-confirm-delete-group"),
                    "#btn-cancel-delete-group": measure_height(page_alice, "#btn-cancel-delete-group"),
                    "#input-delete-group-confirm": measure_height(page_alice, "#input-delete-group-confirm"),
                    "label.delete-group-ack": measure_height(page_alice, "#modal-delete-group label.delete-group-ack"),
                }
                for sel, h in desktop_heights.items():
                    assert h >= 44.0, f"Desktop Fitts violation on {sel}: {h}px < 44px"
                assert_no_horizontal_overflow(page_alice, "desktop-delete-modal")

                contrast_checks = [
                    measure_contrast(page_alice, "#btn-confirm-delete-group", "Armed Delete CTA"),
                    measure_contrast(page_alice, "#btn-cancel-delete-group", "Cancel CTA"),
                    measure_contrast(page_alice, "#modal-delete-group .delete-group-warning__text", "Amber Claims Warning"),
                    measure_contrast(page_alice, "#modal-delete-group .delete-group-shield-note__text", "Surprise Shield Note"),
                    measure_contrast(page_alice, "#delete-group-expected-name", "Expected Circle Name"),
                    measure_contrast(page_alice, "#modal-delete-group .delete-group-ack__text", "Acknowledge Label"),
                ]
                for cc in contrast_checks:
                    assert cc["wcag_pass"], f"WCAG contrast failure: {cc}"

                # Test Mobile 390x844 layout & Fitts's Law (both modal & Danger Zone card)
                page_alice.set_viewport_size({"width": 390, "height": 844})
                page_alice.wait_for_timeout(150)
                assert_no_horizontal_overflow(page_alice, "mobile-delete-modal")
                mobile_heights = {
                    "#btn-confirm-delete-group": measure_height(page_alice, "#btn-confirm-delete-group"),
                    "#btn-cancel-delete-group": measure_height(page_alice, "#btn-cancel-delete-group"),
                    "#input-delete-group-confirm": measure_height(page_alice, "#input-delete-group-confirm"),
                    "label.delete-group-ack": measure_height(page_alice, "#modal-delete-group label.delete-group-ack"),
                }
                for sel, h in mobile_heights.items():
                    assert h >= 44.0, f"Mobile Fitts violation on {sel}: {h}px < 44px"

                # Close modal briefly to check #btn-open-delete-group on mobile, then reopen armed
                page_alice.click("#btn-cancel-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-people-danger-zone")
                open_btn_h_mobile = measure_height(page_alice, "#btn-open-delete-group")
                assert open_btn_h_mobile >= 44.0, f"Mobile #btn-open-delete-group height {open_btn_h_mobile}px < 44px"

                # Restore desktop viewport & reopen modal to execute real deletion
                page_alice.set_viewport_size({"width": 1440, "height": 900})
                page_alice.wait_for_timeout(150)
                page_alice.click("#btn-open-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
                page_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)
                page_alice.fill("#input-delete-group-confirm", "Winter Holiday Circle")
                page_alice.check("#input-delete-group-ack")
                assert page_alice.locator("#btn-confirm-delete-group").is_enabled()

                record_pass(
                    "5. Responsive (1440x900 & 390x844) + Fitts (>= 44px) + WCAG AA/AAA",
                    f"Desktop min={min(desktop_heights.values())}px, Mobile min={min([*mobile_heights.values(), open_btn_h_mobile])}px, "
                    f"Armed CTA contrast={contrast_checks[0]['contrast_ratio']}:1 ({contrast_checks[0]['wcag_grade']}), 0px overflow",
                )

                # ==============================================================
                # 6. Safe Atomic Deletion + Plain-File Disk Wipe + Cross-Group Isolation + Restart
                # ==============================================================
                # Confirm pre-delete plain files exist on disk
                winter_group_file = data_dir / "groups" / f"{winter_id}.json"
                summer_group_file = data_dir / "groups" / f"{summer_id}.json"
                winter_budget_dir = data_dir / "budgets" / winter_id
                presents_dir = data_dir / "presents"
                assert winter_group_file.is_file(), "Precondition: Winter group JSON must exist before delete"
                assert summer_group_file.is_file(), "Precondition: Summer group JSON must exist before delete"
                assert winter_budget_dir.is_dir(), "Precondition: Winter budgets directory must exist before delete"
                pre_winter_presents = [
                    p
                    for p in presents_dir.glob("*.json")
                    if json.loads(p.read_text(encoding="utf-8")).get("group_id") == winter_id
                ]
                assert len(pre_winter_presents) == 4, (
                    f"Precondition: expected 4 Winter presents on disk, found {len(pre_winter_presents)}"
                )

                # Intercept DELETE /api/groups/:id
                delete_responses: list[tuple[int, dict[str, Any], str]] = []

                def on_delete_resp(resp: Any) -> None:
                    if resp.url.endswith(f"/api/groups/{winter_id}") and resp.request.method == "DELETE":
                        raw_text = resp.text()
                        delete_responses.append((resp.status, json.loads(raw_text), raw_text))

                page_alice.on("response", on_delete_resp)
                page_alice.click("#btn-confirm-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)

                # Verify confirmation toast appears & Alice automatically switches to Summer Birthdays
                page_alice.locator('#toast-container .toast:has-text("Deleted \\"Winter Holiday Circle\\" permanently.")').wait_for(
                    state="visible", timeout=10000
                )
                page_alice.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Summer Birthdays'""",
                    timeout=10000,
                )

                assert delete_responses, "Failed to intercept DELETE /api/groups/:id"
                del_status, del_json, del_raw = delete_responses[-1]
                assert del_status == 200, f"Expected 200 OK from DELETE, got {del_status}"
                leaks = scan_json_for_forbidden_substrings(del_json)
                assert not leaks, f"PRIVACY LEAK in DELETE response JSON: {leaks} -> {del_raw}"
                for sub in FORBIDDEN_DELETE_RESPONSE_SUBSTRINGS:
                    assert sub not in del_raw.lower(), f"Forbidden substring {sub!r} found in DELETE response: {del_raw}"

                del_body = del_json["deleted"]
                assert del_body["group_id"] == winter_id
                assert del_body["deleted_presents"] == 4
                assert del_body["deleted_budgets"] == 1
                assert del_body["deleted_subgroups"] == 1
                assert del_body["deleted_avatars"] == 1
                assert not photo_file.exists(), "Deleted circle left a family photo on disk"
                assert del_body["deleted_managed_persons"] == 1

                # Inspect plain files on disk in DATA_DIR
                assert not winter_group_file.exists(), f"DISK WIPE FAILURE: {winter_group_file} still exists!"
                post_winter_presents = [
                    p
                    for p in presents_dir.glob("*.json")
                    if json.loads(p.read_text(encoding="utf-8")).get("group_id") == winter_id
                ]
                assert len(post_winter_presents) == 0, (
                    f"DISK WIPE FAILURE: {len(post_winter_presents)} Winter presents remain on disk!"
                )
                assert not winter_budget_dir.exists(), f"DISK WIPE FAILURE: {winter_budget_dir} still exists!"

                # Verify Summer Birthdays control circle & its wish remain 100% intact
                assert summer_group_file.is_file(), "ISOLATION FAILURE: Summer Birthdays group file missing!"
                summer_wish_file = presents_dir / f"{summer_present_id}.json"
                assert summer_wish_file.is_file(), "ISOLATION FAILURE: Summer Birthdays wish file missing!"

                # Hard-restart Rust server & reload Alice's browser to prove permanent persistence
                old_pid = rust_server.proc.pid if rust_server.proc else None
                rust_server.restart()
                new_pid = rust_server.proc.pid if rust_server.proc else None

                page_alice.reload(wait_until="networkidle")
                page_alice.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Summer Birthdays'""",
                    timeout=10000,
                )
                group_options = page_alice.locator("#group-select option").all_inner_texts()
                assert "Winter Holiday Circle" not in group_options
                assert "Summer Birthdays" in group_options

                page_alice.click("#tab-my-wishlist")
                page_alice.locator('#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")').wait_for(
                    state="visible", timeout=10000
                )

                record_pass(
                    "6. Safe Atomic Deletion + Plain-File Disk Wipe + Cross-Group Isolation + Restart",
                    f"DELETE 200 OK (0 claim/buyer/purchased keys), Winter group/4 presents/budgets wiped on disk, "
                    f"Summer Birthdays + wish intact across restart (PID {old_pid}->{new_pid})",
                )

                # ==============================================================
                # 7. Peer 404 Recovery (Bob)
                # ==============================================================
                err_bob.allow_expected_404 = True
                # Bob is still viewing Winter Holiday Circle in Shopping & Budgets; click Mark as Purchased -> triggers 404
                bob_purchase_btn = page_bob.locator('#my-buying-list [data-action="toggle-purchase"]').first
                bob_purchase_btn.wait_for(state="visible", timeout=10000)
                bob_purchase_btn.click()

                page_bob.locator('#toast-container .toast:has-text("That circle was removed by its organizer.")').wait_for(
                    state="visible", timeout=10000
                )
                page_bob.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
                assert page_bob.locator("#workspace-view").is_hidden()
                bob_stored_gid = page_bob.evaluate("() => window.localStorage.getItem('apfa_active_group_id')")
                assert bob_stored_gid is None, f"Expected Bob active group localStorage cleared, got {bob_stored_gid!r}"
                assert_no_horizontal_overflow(page_bob, "bob-peer-404-recovery")

                record_pass(
                    "7. Peer 404 Recovery (Bob)",
                    "Bob action on deleted circle gracefully caught 404, displayed organizer-removed toast, landed on #empty-groups-view with 0 page errors",
                )

                # ==============================================================
                # 8. Deleting the Last Circle -> Smooth Empty Onboarding
                # ==============================================================
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)
                page_alice.click("#btn-open-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
                page_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)
                page_alice.fill("#input-delete-group-confirm", "Summer Birthdays")
                page_alice.check("#input-delete-group-ack")
                page_alice.click("#btn-confirm-delete-group")

                page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
                page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
                assert page_alice.locator("#workspace-view").is_hidden()
                alice_stored_gid = page_alice.evaluate("() => window.localStorage.getItem('apfa_active_group_id')")
                assert alice_stored_gid is None, (
                    f"Expected Alice localStorage apfa_active_group_id cleared, got {alice_stored_gid!r}"
                )
                assert not summer_group_file.exists(), "Summer Birthdays group file must be deleted on disk"
                assert not summer_wish_file.exists(), "Summer Birthdays wish file must be deleted on disk"

                err_alice.assert_clean()
                err_bob.assert_clean_allowing_peer_404()

                record_pass(
                    "8. Deleting the Last Circle -> Smooth Empty Onboarding",
                    "Alice transitioned cleanly to #empty-groups-view, apfa_active_group_id cleared, Summer files wiped, 0 console/page errors",
                )

                ctx_alice.close()
                ctx_bob.close()
                browser.close()

        except Exception as exc:
            results["failed"] += 1
            results["error"] = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            raise
        finally:
            rust_server.stop()
            store_server.stop()
            oauth_server.stop()

    report_path = PROOFS_DIR / "safe_group_deletion_e2e_report.json"
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print("=== Running Safe Group Deletion Playwright E2E Suite (PR #5) ===")
    report = run_safe_group_deletion_suite()
    print(
        f"\nALL {report['passed']}/{report['passed'] + report['failed']} SAFE GROUP DELETION E2E SUITES PASSED! "
        f"Report -> {PROOFS_DIR / 'safe_group_deletion_e2e_report.json'}"
    )
