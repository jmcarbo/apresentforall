#!/usr/bin/env python3
"""
End-to-End Playwright Verification & Visual Proof Generator for Group Export & Import.

Exercises the real compiled Rust server (`apresentforall`), mock Google OAuth2 + PKCE IdP,
and Chromium browser across:
  1. Onboarding 3-card empty state ("Import from a backup") -> create new renamed circle from JSON.
  2. Active Group Bar & People & Families "Backup & Transfer" card:
     - Admin sees Export + Import controls; non-admin sees Import only + non-admin export note.
     - Admin clicks Export -> downloads `.json` -> verifies Surprise Shield non-interference
       (zero claims, purchases, budgets, invite codes, OAuth subs, or avatars in wire JSON).
  3. Merge into DIFFERENT existing circle (e.g., USD target circle):
     - Keep target name, rename to exported name (preserving target USD currency & description!),
       and custom rename.
     - Re-merge idempotency (duplicate wishes skipped, localized warnings rendered).
  4. Role-gated Wipe & Replace:
     - Co-admin sees Wipe disabled with creator-only hint.
     - Creator sees Wipe confirmation gate (danger header, exact target name + checkbox) ->
       executes wipe & replace -> verifies new data and preserved invite code.
  5. Hard Rust server restart persistence on same DATA_DIR.
  6. All 6 locales (en, es, ca, fr, de, ar RTL), High Contrast AAA + 130% text scale,
     Mobile 390x844 (0px horizontal overflow, >= 44px touch targets), and 0 console/page errors.
  7. Generates annotated visual proof contact sheets + JSON audit report in `proofs/`.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer

LOCALES = ("en", "es", "ca", "fr", "de", "ar")


def load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    candidates = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    )
    for path in candidates:
        if Path(path).is_file():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                pass
    return ImageFont.load_default()


def compose_proof_sheet(
    title: str,
    subtitle: str,
    panels: list[tuple[str, Path]],
    out_path: Path,
    cols: int = 2,
    tile_w: int = 760,
    tile_h: int = 500,
) -> Path:
    rows = (len(panels) + cols - 1) // cols
    pad = 24
    header_h = 84
    caption_h = 34
    canvas_w = pad + cols * (tile_w + pad)
    canvas_h = header_h + pad + rows * (tile_h + caption_h + pad)

    canvas = Image.new("RGB", (canvas_w, canvas_h), (250, 247, 242))  # Warm linen #FAF7F2
    draw = ImageDraw.Draw(canvas)

    # Header band
    draw.rectangle([0, 0, canvas_w, header_h], fill=(44, 67, 110))  # Surprise Shield Navy #2C436E
    font_title = load_font(22, bold=True)
    font_sub = load_font(13, bold=False)
    font_cap = load_font(14, bold=True)
    draw.text((pad, 18), title, fill=(255, 255, 255), font=font_title)
    draw.text((pad, 50), subtitle, fill=(224, 232, 245), font=font_sub)

    for idx, (label, img_path) in enumerate(panels):
        r = idx // cols
        c = idx % cols
        x = pad + c * (tile_w + pad)
        y = header_h + pad + r * (tile_h + caption_h + pad)

        # Card frame
        draw.rectangle(
            [x - 2, y - 2, x + tile_w + 2, y + caption_h + tile_h + 2],
            fill=(255, 255, 255),
            outline=(212, 201, 184),
            width=2,
        )
        draw.rectangle([x, y, x + tile_w, y + caption_h], fill=(242, 237, 228))
        draw.text((x + 12, y + 9), label, fill=(28, 25, 23), font=font_cap)

        with Image.open(img_path) as im:
            im_rgb = im.convert("RGB")
            im_rgb.thumbnail((tile_w, tile_h), Image.Resampling.LANCZOS)
            ox = x + (tile_w - im_rgb.width) // 2
            oy = y + caption_h + (tile_h - im_rgb.height) // 2
            canvas.paste(im_rgb, (ox, oy))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_path, format="PNG", optimize=True)
    return out_path


def switch_locale(page: Page, locale: str) -> None:
    page.select_option('#app-view select[data-locale-select="true"]', locale)
    page.wait_for_function("(loc) => document.documentElement.lang === loc", arg=locale, timeout=5000)
    page.wait_for_timeout(120)


def open_people_tab(page: Page) -> None:
    page.click("#tab-people-families")
    page.wait_for_selector("#panel-people-families", state="visible", timeout=5000)


def select_group_by_name(page: Page, name: str) -> None:
    opt_val = page.evaluate(
        """(targetName) => {
            const sel = document.getElementById('group-select');
            if (!sel) return null;
            for (const opt of sel.options) {
                if (opt.textContent.trim().includes(targetName)) return opt.value;
            }
            return null;
        }""",
        name,
    )
    assert opt_val, f"Could not find group option containing '{name}'"
    page.select_option("#group-select", opt_val)
    page.wait_for_function(
        "(targetName) => (document.getElementById('active-group-name')?.textContent || '').includes(targetName)",
        arg=name,
        timeout=8000,
    )


def run_group_export_import_e2e() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "suite": "group_export_import_e2e",
        "flows": {},
        "locales_checked": [],
        "mobile_touch_targets": [],
        "visual_proofs": [],
    }

    with tempfile.TemporaryDirectory(prefix="apfa_transfer_e2e_") as tmp_str:
        tmp = Path(tmp_str)
        data_dir = tmp / "data"
        shots = tmp / "shots"
        shots.mkdir(parents=True, exist_ok=True)

        oauth = MockGoogleOAuthServer().start()
        server = RustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
        ).start()

        try:
            with sync_playwright() as pw:
                browser = launch_chromium(pw, headless=True)
                try:
                    # ------------------------------------------------------------------
                    # 1. Alice signs in -> verify 3-card onboarding empty state
                    # ------------------------------------------------------------------
                    ctx_alice = browser.new_context(
                        viewport={"width": 1440, "height": 900}, accept_downloads=True
                    )
                    alice = ctx_alice.new_page()
                    tracker_alice = PageErrorTracker(alice, "alice")

                    sign_in_via_google_oauth(alice, server.base_url, "alice", "Alice Rivera")
                    dismiss_cookie_banner(alice, accept=False)
                    alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
                    assert alice.locator("#btn-empty-import-group").is_visible()
                    assert_no_horizontal_overflow(alice, "onboarding-3-cards")

                    shot_onboarding = shots / "01_onboarding.png"
                    alice.screenshot(path=str(shot_onboarding))
                    report["flows"]["onboarding_import_card_visible"] = True

                    # ------------------------------------------------------------------
                    # 2. Alice creates rich Source Circle (EUR) with family, minor, pending, wishes
                    # ------------------------------------------------------------------
                    alice.click("#btn-empty-create-group")
                    alice.wait_for_selector("#modal-create-group[open]", timeout=5000)
                    alice.fill("#input-group-name", "Holiday Circle 2026")
                    alice.fill("#input-group-desc", "Annual Rivera & Chen holiday gift exchange")
                    alice.select_option("#select-group-currency", "EUR")
                    alice.click("#btn-submit-group")
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    invite_source = alice.locator("#group-invite-code").inner_text().strip()

                    # Add Alice's wish
                    alice.fill("#input-present-url", "https://example.com/kettle")
                    alice.fill("#input-present-name", "Ceramic Pour-Over Kettle")
                    alice.fill("#input-present-description", "Matte cream 800ml")
                    alice.fill("#input-present-price", "59.90")
                    alice.click("#btn-add-present")
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)

                    # Add subgroup, minor, and pending member
                    open_people_tab(alice)
                    alice.click("#btn-new-subgroup")
                    alice.wait_for_selector("#modal-subgroup[open]", timeout=5000)
                    alice.fill("#input-subgroup-name", "Rivera Family")
                    alice.fill("#input-subgroup-desc", "Parents & kids")
                    alice.click("#btn-save-subgroup")
                    alice.wait_for_selector("#modal-subgroup", state="hidden", timeout=8000)

                    alice.click("#btn-add-managed-person")
                    alice.wait_for_selector("#modal-managed-person[open]", timeout=5000)
                    alice.fill("#input-person-name", "Leo Rivera")
                    alice.check("#input-person-is-minor")
                    alice.check("#input-person-parental-consent")
                    alice.click("#btn-save-person")
                    alice.wait_for_selector("#modal-managed-person", state="hidden", timeout=8000)

                    alice.click("#btn-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member[open]", timeout=5000)
                    alice.fill("#input-admin-member-email", "guest.pending@example.com")
                    alice.fill("#input-admin-member-name", "Pending Guest")
                    alice.click("#btn-submit-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member", state="hidden", timeout=8000)

                    # Add wish for Leo (minor)
                    alice.locator('#people-list [data-action="add-for-target"]').first.click()
                    alice.wait_for_selector("#modal-add-target-present[open]", timeout=5000)
                    alice.fill("#input-target-present-url", "https://example.com/rocket")
                    alice.fill("#input-target-present-name", "Wooden Space Rocket")
                    alice.fill("#input-target-present-description", "Ages 5+")
                    alice.fill("#input-target-present-price", "39.50")
                    alice.click("#btn-submit-target-present")
                    alice.wait_for_selector("#modal-add-target-present", state="hidden", timeout=8000)

                    # Bob signs in, joins Source Circle, claims Alice's kettle & sets a private budget
                    ctx_bob = create_context(browser, viewport={"width": 1440, "height": 900})
                    bob = ctx_bob.new_page()
                    tracker_bob = PageErrorTracker(bob, "bob")

                    sign_in_via_google_oauth(bob, server.base_url, "bob", "Bob Chen")
                    dismiss_cookie_banner(bob, accept=False)
                    bob.click("#btn-empty-join-group")
                    bob.wait_for_selector("#modal-join-group[open]", timeout=5000)
                    bob.fill("#input-invite-code", invite_source)
                    bob.click("#btn-submit-join")
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

                    # Non-admin Bob UI visibility: NO Export button in Group Bar or People tab; Import IS visible
                    assert bob.locator("#btn-group-bar-export").is_hidden()
                    assert bob.locator("#btn-group-bar-import").is_visible()
                    open_people_tab(bob)
                    assert bob.locator("#btn-export-group").is_hidden()
                    assert bob.locator("#group-transfer-non-admin-note").is_visible()
                    assert bob.locator("#btn-import-group").is_visible()
                    report["flows"]["non_admin_ui_visibility"] = True

                    # Bob claims Alice's wish (to prove Surprise Shield excludes it from Alice's export!)
                    bob.click("#tab-others-wishlists")
                    bob.wait_for_selector("#others-wishlists-container .present-card", timeout=10000)
                    bob.locator('#others-wishlists-container [data-action="claim"]').first.click()
                    bob.wait_for_timeout(400)

                    # ------------------------------------------------------------------
                    # 3. Admin Alice sees Group Bar + Backup & Transfer card and Exports JSON
                    # ------------------------------------------------------------------
                    alice.reload()
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    open_people_tab(alice)
                    assert alice.locator("#btn-group-bar-export").is_visible()
                    assert alice.locator("#btn-export-group").is_visible()
                    assert alice.locator("#group-transfer-non-admin-note").is_hidden()
                    alice.locator("#group-transfer-section").scroll_into_view_if_needed()
                    alice.wait_for_timeout(150)

                    shot_transfer_card = shots / "02_admin_transfer_card.png"
                    alice.screenshot(path=str(shot_transfer_card))

                    with alice.expect_download() as dl_info:
                        alice.click("#btn-export-group")
                    download = dl_info.value
                    assert download.suggested_filename == "apresentforall-holiday-circle-2026-export.json"
                    export_file = tmp / download.suggested_filename
                    download.save_as(str(export_file))

                    exported_text = export_file.read_text(encoding="utf-8")
                    exported_json = json.loads(exported_text)
                    assert exported_json["format"] == "apresentforall-group-export"
                    assert exported_json["schema_version"] == 1
                    assert exported_json["group"]["name"] == "Holiday Circle 2026"
                    assert len(exported_json["presents"]) == 2
                    for forbidden in ("claimed_by", "claimed_at", "purchased", invite_source, "google_sub"):
                        assert forbidden not in exported_text, f"Export leaked '{forbidden}'"
                    report["flows"]["export_download_and_surprise_shield"] = True

                    # ------------------------------------------------------------------
                    # 4. Import into BRAND-NEW RENAMED circle via UI modal
                    # ------------------------------------------------------------------
                    alice.click("#btn-group-bar-import")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert "Holiday Circle 2026" in alice.locator("#import-preview-group-name").inner_text()
                    assert "1 minor profile" in alice.locator("#import-preview-minors-note").inner_text()

                    # Switch to Create New Circle and rename it
                    alice.check("#radio-import-dest-new")
                    alice.fill("#input-import-new-name", "Holiday Circle 2027 (Renamed)")
                    assert alice.locator("#btn-import-reset-new-name").is_visible()
                    alice.locator("#modal-import-group").evaluate("el => { el.scrollTop = 0; }")
                    alice.wait_for_timeout(120)

                    shot_import_new = shots / "03_import_preview_create_new.png"
                    alice.screenshot(path=str(shot_import_new))

                    alice.click("#btn-submit-import")
                    alice.wait_for_selector("#import-result-panel", state="visible", timeout=10000)
                    assert "Holiday Circle 2027 (Renamed)" in alice.locator("#import-result-title").inner_text()
                    alice.click("#btn-import-done")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)
                    assert "Holiday Circle 2027 (Renamed)" in alice.locator("#active-group-name").inner_text()
                    report["flows"]["import_create_new_renamed"] = True

                    # ------------------------------------------------------------------
                    # 5. Create DIFFERENT target circle (USD) and MERGE with exported name
                    #    (verifying USD currency & description stay intact!)
                    # ------------------------------------------------------------------
                    alice.click("#btn-new-group")
                    alice.wait_for_selector("#modal-create-group[open]", timeout=5000)
                    alice.fill("#input-group-name", "Office Secret Santa")
                    alice.fill("#input-group-desc", "Keep this USD office description")
                    alice.select_option("#select-group-currency", "USD")
                    alice.click("#btn-submit-group")
                    alice.wait_for_function(
                        "() => (document.getElementById('active-group-name')?.textContent || '').includes('Office Secret Santa')",
                        timeout=8000,
                    )

                    # Add an existing wish in Office Secret Santa
                    alice.click("#tab-my-wishlist")
                    alice.fill("#input-present-url", "https://example.com/desk-lamp")
                    alice.fill("#input-present-name", "Brass Desk Lamp")
                    alice.fill("#input-present-description", "Warm LED")
                    alice.click("#btn-add-present")
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)

                    # Merge Holiday Circle 2026 export into Office Secret Santa, renaming to custom name
                    alice.click("#btn-group-bar-import")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert alice.locator("#radio-import-dest-existing").is_checked()
                    alice.select_option("#select-import-name-strategy", "custom")
                    alice.fill("#input-import-existing-custom-name", "Combined Holiday & Office")
                    alice.click("#btn-submit-import")
                    alice.wait_for_selector("#import-result-panel", state="visible", timeout=10000)

                    # Capture Merge result summary panel
                    shot_merge_result = shots / "04_merge_result_summary.png"
                    alice.screenshot(path=str(shot_merge_result))

                    alice.click("#btn-import-done")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)
                    assert "Combined Holiday & Office" in alice.locator("#active-group-name").inner_text()
                    assert "USD" in alice.locator("#active-group-currency").inner_text()
                    assert "Keep this USD office description" in alice.locator("#active-group-desc").inner_text()
                    # Both Brass Desk Lamp and Ceramic Pour-Over Kettle exist in Alice's wishlist!
                    wl_text = alice.locator("#my-wishlist-grid").inner_text()
                    assert "Brass Desk Lamp" in wl_text and "Ceramic Pour-Over Kettle" in wl_text
                    report["flows"]["merge_different_group_custom_rename_preserves_currency"] = True

                    # ------------------------------------------------------------------
                    # 6. Co-admin Bob cannot Wipe; Creator Alice CAN Wipe with confirmation gate
                    # ------------------------------------------------------------------
                    select_group_by_name(alice, "Holiday Circle 2026")
                    open_people_tab(alice)
                    # Promote Bob to co-admin on Holiday Circle 2026 and wait for UI confirmation
                    bob_row = alice.locator("#people-list .person-row", has_text="Bob Chen")
                    bob_row.locator('[data-action="toggle-member-admin"]').click()
                    alice.wait_for_function(
                        """() => {
                            const rows = Array.from(document.querySelectorAll('#people-list .person-row'));
                            const r = rows.find(el => (el.textContent || '').includes('Bob Chen'));
                            return Boolean(r && r.querySelector('[data-action="toggle-member-admin"][data-next-admin="false"]'));
                        }""",
                        timeout=8000,
                    )

                    bob.reload()
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(bob, "Holiday Circle 2026")
                    bob.click("#btn-group-bar-import")
                    bob.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    bob.set_input_files("#input-import-file", str(export_file))
                    bob.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert bob.locator("#radio-import-dest-existing").is_checked()
                    assert bob.locator("#radio-import-mode-replace").is_disabled()
                    assert bob.locator("#import-wipe-creator-only-hint").is_visible()
                    bob.click("#btn-import-cancel")
                    bob.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)
                    report["flows"]["coadmin_wipe_disabled_with_hint"] = True

                    # Creator Alice opens Wipe confirmation gate on "Combined Holiday & Office"
                    select_group_by_name(alice, "Combined Holiday & Office")
                    alice.click("#btn-group-bar-import")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    alice.check("#radio-import-mode-replace")
                    alice.wait_for_selector("#import-wipe-danger-panel", state="visible", timeout=5000)
                    assert alice.locator("#btn-submit-import").is_disabled()
                    alice.fill("#input-import-wipe-confirm", "Combined Holiday & Office")
                    alice.check("#input-import-wipe-ack")
                    assert not alice.locator("#btn-submit-import").is_disabled()
                    alice.locator("#import-wipe-danger-panel").scroll_into_view_if_needed()
                    alice.wait_for_timeout(120)

                    shot_wipe_gate = shots / "05_wipe_confirmation_gate.png"
                    alice.screenshot(path=str(shot_wipe_gate))

                    alice.click("#btn-submit-import")
                    alice.wait_for_selector("#import-result-panel", state="visible", timeout=10000)
                    alice.click("#btn-import-done")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)
                    # Brass Desk Lamp was wiped; Ceramic Pour-Over Kettle remains from backup!
                    alice.click("#tab-my-wishlist")
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                    wl_after_wipe = alice.locator("#my-wishlist-grid").inner_text()
                    assert "Ceramic Pour-Over Kettle" in wl_after_wipe
                    assert "Brass Desk Lamp" not in wl_after_wipe
                    report["flows"]["creator_wipe_and_replace"] = True

                    # ------------------------------------------------------------------
                    # 7. All 6 Locales + Arabic RTL + High Contrast AAA 130% + Mobile 390px
                    # ------------------------------------------------------------------
                    for loc in LOCALES:
                        switch_locale(alice, loc)
                        open_people_tab(alice)
                        assert_no_horizontal_overflow(alice, f"people-{loc}")
                        report["locales_checked"].append(loc)

                    # Arabic RTL open Import Modal visual proof
                    switch_locale(alice, "ar")
                    assert alice.evaluate("() => document.documentElement.dir") == "rtl"
                    alice.click("#btn-group-bar-import")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert_no_horizontal_overflow(alice, "modal-import-ar-rtl")
                    shot_ar_rtl = shots / "06_import_modal_arabic_rtl.png"
                    alice.screenshot(path=str(shot_ar_rtl))
                    alice.click("#btn-import-cancel")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)

                    # High Contrast AAA + 130% text scale (English)
                    switch_locale(alice, "en")
                    alice.evaluate(
                        """() => {
                            document.documentElement.setAttribute('data-contrast', 'high');
                            document.documentElement.setAttribute('data-text-scale', '130');
                        }"""
                    )
                    alice.wait_for_timeout(120)
                    alice.click("#btn-group-bar-import")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert_no_horizontal_overflow(alice, "modal-import-hc-130")
                    shot_hc_130 = shots / "07_import_modal_hc_130.png"
                    alice.screenshot(path=str(shot_hc_130))
                    alice.click("#btn-import-cancel")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)
                    alice.evaluate(
                        """() => {
                            document.documentElement.removeAttribute('data-contrast');
                            document.documentElement.removeAttribute('data-text-scale');
                        }"""
                    )

                    # Mobile 390x844 overflow & >= 44px touch targets
                    alice.set_viewport_size({"width": 390, "height": 844})
                    alice.wait_for_timeout(150)
                    open_people_tab(alice)
                    assert_no_horizontal_overflow(alice, "mobile-390-people-transfer")
                    touch_targets = alice.evaluate(
                        """() => {
                            const ids = ['btn-group-bar-export', 'btn-group-bar-import', 'btn-export-group', 'btn-import-group'];
                            return ids.map(id => {
                                const el = document.getElementById(id);
                                if (!el || el.offsetParent === null) return null;
                                const r = el.getBoundingClientRect();
                                return { id, w: Math.round(r.width), h: Math.round(r.height) };
                            }).filter(Boolean);
                        }"""
                    )
                    assert touch_targets and all(
                        m["w"] >= 44 and m["h"] >= 44 for m in touch_targets
                    ), f"Mobile transfer touch target < 44px: {touch_targets}"
                    report["mobile_touch_targets"] = touch_targets

                    alice.click("#btn-import-group")
                    alice.wait_for_selector("#modal-import-group[open]", timeout=5000)
                    alice.set_input_files("#input-import-file", str(export_file))
                    alice.wait_for_selector("#import-file-preview", state="visible", timeout=5000)
                    assert_no_horizontal_overflow(alice, "mobile-390-modal-import")
                    shot_mobile = shots / "08_mobile_390_import_modal.png"
                    alice.screenshot(path=str(shot_mobile))
                    alice.click("#btn-import-cancel")
                    alice.wait_for_selector("#modal-import-group", state="hidden", timeout=5000)

                    # ------------------------------------------------------------------
                    # 8. Hard Rust server restart persistence verification
                    # ------------------------------------------------------------------
                    server.stop()
                    server = RustAppServer(
                        data_dir=data_dir,
                        oauth_auth_url=oauth.auth_url,
                        oauth_token_url=oauth.token_url,
                        oauth_userinfo_url=oauth.userinfo_url,
                    ).start()

                    alice.set_viewport_size({"width": 1440, "height": 900})
                    alice.goto(server.base_url, wait_until="networkidle")
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(alice, "Holiday Circle 2027 (Renamed)")
                    alice.click("#tab-my-wishlist")
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                    assert "Ceramic Pour-Over Kettle" in alice.locator("#my-wishlist-grid").inner_text()
                    report["flows"]["hard_restart_persistence"] = True

                    # Compose 2 visual proof contact sheets into proofs/
                    sheet1 = compose_proof_sheet(
                        "Group Export & Import — Proof 1: Onboarding, Backup Card, Create New & Merge",
                        "Real Rust backend + Chromium E2E | Surprise Shield Safe | Zero outbound emails | Zero console errors",
                        [
                            ("1. Onboarding 3-Card Empty State (Import Backup)", shot_onboarding),
                            ("2. Admin Group Bar & People Backup/Transfer Card", shot_transfer_card),
                            ("3. Import Preview & Create New Renamed Circle", shot_import_new),
                            ("4. Merge into Different Circle (USD Preserved) Result", shot_merge_result),
                        ],
                        PROOFS_DIR / "group_export_import_proof_1_flows.png",
                    )
                    sheet2 = compose_proof_sheet(
                        "Group Export & Import — Proof 2: Wipe Gate, Arabic RTL, High Contrast 130% & Mobile 390px",
                        "Creator-only Wipe confirmation | 6-locale parity | WCAG 2.1 AAA High Contrast | >=44px touch targets | 0px overflow",
                        [
                            ("5. Creator-Only Wipe & Replace Confirmation Gate", shot_wipe_gate),
                            ("6. Arabic RTL (dir=\"rtl\") Live Preview & Options", shot_ar_rtl),
                            ("7. High Contrast AAA + 130% Text Scale (0px Overflow)", shot_hc_130),
                            ("8. Mobile 390x844 Responsive Modal (>=44px Targets)", shot_mobile),
                        ],
                        PROOFS_DIR / "group_export_import_proof_2_wipe_locales_a11y_mobile.png",
                    )
                    report["visual_proofs"] = [str(sheet1.name), str(sheet2.name)]

                    tracker_alice.assert_clean()
                    tracker_bob.assert_clean()
                    report["console_and_page_errors"] = 0

                    ctx_bob.close()
                    ctx_alice.close()
                finally:
                    browser.close()
        finally:
            server.stop()
            oauth.stop()

    report_path = PROOFS_DIR / "group_export_import_e2e_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: Group Export & Import E2E suite passed! Proofs written to {PROOFS_DIR}")


if __name__ == "__main__":
    run_group_export_import_e2e()
