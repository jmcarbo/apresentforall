#!/usr/bin/env python3
"""
End-to-End Playwright Verification for Admin-Managed Group Avatars (With or Without Login).

Exercises the real compiled Rust server (`apresentforall`), mock Google OAuth2 + PKCE IdP,
and Chromium browser across:
  1. Multi-user role authorization UI:
     - Admin sees >= 44x44 .avatar-trigger AND explicit "Photo" button on signed-in members,
       non-login managed persons, AND pending invited members.
     - Non-admin sees NO edit trigger / Photo button on other signed-in members or pending members.
     - Promoting/demoting co-admin dynamically grants/revokes these UI controls.
  2. Admin setting, replacing, and removing a photo for a signed-in member:
     - Strict group-scoped precedence (group photo > personal custom > Google OAuth > initials).
     - Strict cross-group isolation (Group A override NEVER leaks into Group B or member's header).
     - Propagation across all surfaces: Group Bar, People & Families, Group Wishlists (filter pill
       + recipient header), My Buying, and Group Status.
     - GDPR Art. 21 self-sovereignty: non-admin member can unilaterally remove an admin-set circle
       photo from their own modal while preserving their personal photo.
     - EXIF/GPS stripped 100% on disk; zero orphaned files after replace/remove.
  3. Admin setting a photo for people WITHOUT login:
     - Non-login managed person via the explicit "Photo" button.
     - Pending invited member (before first login): photo displays in People & Families AND Group
       Status, auto-promotes when the invitee signs in via Google OAuth, and deletes cleanly on
       disk if a pending invitation is removed.
  4. Modal resilience & accessibility:
     - Stale state reset across targets (staging without saving -> closing -> opening another target).
     - Invalid .svg rejection + live locale re-translation inside open modal.
     - Exact keyboard focus restoration to the clicked trigger ("Photo" button vs `.avatar-trigger`).
  5. Hard Rust server restart persistence, cookie Reject Non-Essential (0 external media requests),
     6-locale parity including Arabic RTL, High-Contrast AAA, Mobile 390x844 (0px overflow,
     >= 44x44 hit targets), and 0 console/page/CSP errors.
"""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (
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

EXIF_SECRET_MARKER = b"GPS-ADMIN-AVATAR-SECRET-41.3851N"
LOCALES = ("en", "es", "ca", "fr", "de", "ar")


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def make_portrait_png(
    path: Path,
    *,
    bg: tuple[int, int, int],
    accent: tuple[int, int, int],
    secret_marker: bytes | None = EXIF_SECRET_MARKER,
) -> Path:
    img = Image.new("RGB", (300, 240), bg)
    draw = ImageDraw.Draw(img)
    draw.ellipse([100, 40, 200, 140], fill=accent, outline=(255, 255, 255), width=4)
    draw.pieslice([65, 136, 235, 270], 180, 360, fill=accent, outline=(255, 255, 255), width=4)
    raw_path = path.with_suffix(".raw.png")
    img.save(raw_path, format="PNG")
    raw = raw_path.read_bytes()
    raw_path.unlink(missing_ok=True)
    if secret_marker:
        injected = (
            raw[:33]
            + _png_chunk(b"tEXt", b"Comment\x00" + secret_marker)
            + _png_chunk(b"eXIf", b"Exif\x00\x00" + secret_marker)
            + raw[33:]
        )
        path.write_bytes(injected)
    else:
        path.write_bytes(raw)
    return path


def count_disk_avatars(data_dir: Path) -> list[Path]:
    av_dir = data_dir / "avatars"
    if not av_dir.exists():
        return []
    return sorted([p for p in av_dir.iterdir() if p.is_file()])


def assert_no_exif_on_disk(data_dir: Path) -> None:
    for p in count_disk_avatars(data_dir):
        data = p.read_bytes()
        assert EXIF_SECRET_MARKER not in data, f"EXIF secret leaked into disk file {p.name}"


def switch_locale(page: Page, locale: str) -> None:
    page.select_option('#app-view select[data-locale-select="true"]', locale)
    page.wait_for_function("(loc) => document.documentElement.lang === loc", arg=locale, timeout=5000)
    page.wait_for_timeout(100)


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
    assert opt_val, f"Could not find group option matching {name!r}"
    page.select_option("#group-select", opt_val)
    page.wait_for_function(
        "(targetName) => (document.getElementById('active-group-name')?.textContent || '').includes(targetName)",
        arg=name,
        timeout=8000,
    )
    page.wait_for_timeout(200)


def run_admin_group_avatar_e2e() -> None:
    with tempfile.TemporaryDirectory(prefix="apfa_admin_avatars_") as tmp_str:
        tmp_dir = Path(tmp_str)
        data_dir = tmp_dir / "data"

        bob_personal_png = make_portrait_png(tmp_dir / "bob_personal.png", bg=(232, 240, 248), accent=(44, 92, 148))
        bob_group_png_1 = make_portrait_png(tmp_dir / "bob_group_1.png", bg=(248, 232, 224), accent=(184, 74, 57))
        bob_group_png_2 = make_portrait_png(tmp_dir / "bob_group_2.png", bg=(226, 242, 232), accent=(45, 108, 78))
        leo_png = make_portrait_png(tmp_dir / "leo.png", bg=(244, 238, 212), accent=(156, 108, 22))
        carol_pending_png = make_portrait_png(tmp_dir / "carol_pending.png", bg=(236, 228, 246), accent=(106, 68, 152))
        frank_pending_png = make_portrait_png(tmp_dir / "frank_pending.png", bg=(246, 226, 234), accent=(158, 56, 98))
        bad_svg = tmp_dir / "evil.svg"
        bad_svg.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', encoding="utf-8")

        oauth = MockGoogleOAuthServer().start()
        server = RustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
        ).start()

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)
                try:
                    # 1. Alice (Admin) signs in with Reject Non-Essential cookies -> external_media OFF
                    ctx_alice = create_context(browser, viewport={"width": 1440, "height": 900})
                    alice = ctx_alice.new_page()
                    tracker_alice = PageErrorTracker(alice, "alice")
                    external_media_reqs: list[str] = []

                    def track_external(req: Any) -> None:
                        u = req.url
                        if u.startswith("http") and not u.startswith(server.base_url) and not u.startswith(oauth.base_url):
                            external_media_reqs.append(u)

                    alice.on("request", track_external)

                    sign_in_via_google_oauth(alice, server.base_url, "alice", "Alice Rivera")
                    dismiss_cookie_banner(alice, accept=False)

                    # Create Circle A
                    alice.click("#btn-empty-create-group")
                    alice.wait_for_selector("#modal-create-group[open]", timeout=5000)
                    alice.fill("#input-group-name", "Circle Alpha")
                    alice.fill("#input-group-desc", "Primary family circle")
                    alice.click("#btn-submit-group")
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    invite_a = alice.locator("#group-invite-code").inner_text().strip()

                    # Create Circle B
                    alice.click("#btn-new-group")
                    alice.wait_for_selector("#modal-create-group[open]", timeout=5000)
                    alice.fill("#input-group-name", "Circle Beta")
                    alice.fill("#input-group-desc", "Secondary work circle")
                    alice.click("#btn-submit-group")
                    alice.wait_for_function(
                        "() => (document.getElementById('active-group-name')?.textContent || '').includes('Circle Beta')",
                        timeout=8000,
                    )
                    invite_b = alice.locator("#group-invite-code").inner_text().strip()
                    select_group_by_name(alice, "Circle Alpha")

                    # 2. Bob (Non-Admin) signs in, uploads his own personal avatar, and joins Circle A & B
                    ctx_bob = create_context(browser, viewport={"width": 1440, "height": 900})
                    bob = ctx_bob.new_page()
                    tracker_bob = PageErrorTracker(bob, "bob")

                    sign_in_via_google_oauth(bob, server.base_url, "bob", "Bob Chen")
                    dismiss_cookie_banner(bob, accept=False)

                    # Bob uploads personal avatar via header
                    bob.click("#btn-user-profile-avatar")
                    bob.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    bob.set_input_files("#input-avatar-file", str(bob_personal_png))
                    bob.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    bob.click("#btn-avatar-save")
                    bob.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    bob.wait_for_function(
                        "() => (document.querySelector('#user-profile-avatar img')?.getAttribute('src') || '').startsWith('/api/avatars/avt_')",
                        timeout=8000,
                    )
                    bob_personal_src = bob.locator("#user-profile-avatar img").get_attribute("src")
                    assert bob_personal_src and bob_personal_src.startswith("/api/avatars/avt_")
                    assert len(count_disk_avatars(data_dir)) == 1

                    # Bob joins Circle Alpha and adds a wish so Alice can see him in Group Wishlists & My Buying
                    bob.click("#btn-empty-join-group")
                    bob.wait_for_selector("#modal-join-group[open]", timeout=5000)
                    bob.fill("#input-invite-code", invite_a)
                    bob.click("#btn-submit-join")
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

                    bob.click("#tab-my-wishlist")
                    bob.wait_for_selector("#panel-my-wishlist", state="visible", timeout=5000)
                    bob.fill("#input-present-url", "https://example.com/matcha")
                    bob.fill("#input-present-name", "Matcha Whisk Set")
                    bob.fill("#input-present-description", "Bamboo whisk and ceramic bowl")
                    bob.click("#btn-add-present")
                    bob.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)

                    # Bob also joins Circle Beta
                    bob.click("#btn-join-group")
                    bob.wait_for_selector("#modal-join-group[open]", timeout=5000)
                    bob.fill("#input-invite-code", invite_b)
                    bob.click("#btn-submit-join")
                    bob.wait_for_function(
                        "() => (document.getElementById('active-group-name')?.textContent || '').includes('Circle Beta')",
                        timeout=8000,
                    )
                    select_group_by_name(bob, "Circle Alpha")

                    # 3. Alice adds subgroup, non-login person Leo + pending members Carol & Frank in Circle Alpha
                    alice.reload()
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(alice, "Circle Alpha")
                    open_people_tab(alice)

                    # Create a family subgroup & assign Bob to it so subgroup-card avatar propagation is verified
                    alice.click("#btn-new-subgroup")
                    alice.wait_for_selector("#modal-subgroup[open]", timeout=5000)
                    alice.fill("#input-subgroup-name", "Chen Household")
                    alice.click("#btn-save-subgroup")
                    alice.wait_for_selector("#modal-subgroup", state="hidden", timeout=8000)
                    alice.wait_for_selector("#subgroups-grid .subgroup-card", timeout=8000)
                    bob_row_select = alice.locator("#people-list .person-row", has_text="Bob Chen").locator("select").first
                    chen_opt_val = bob_row_select.evaluate(
                        """(sel) => {
                            for (const opt of sel.options) {
                                if (opt.textContent.trim().includes('Chen Household')) return opt.value;
                            }
                            return null;
                        }"""
                    )
                    assert chen_opt_val, "Could not find Chen Household option in Bob's subgroup select"
                    bob_row_select.select_option(chen_opt_val)
                    alice.wait_for_function(
                        "() => (document.querySelector('#subgroups-grid .subgroup-card')?.textContent || '').includes('Bob Chen')",
                        timeout=8000,
                    )

                    # Add managed person Leo (minor with parental consent)
                    alice.click("#btn-add-managed-person")
                    alice.wait_for_selector("#modal-managed-person[open]", timeout=5000)
                    alice.fill("#input-person-name", "Leo Rivera")
                    alice.check("#input-person-is-minor")
                    alice.check("#input-person-parental-consent")
                    alice.click("#btn-save-person")
                    alice.wait_for_selector("#modal-managed-person", state="hidden", timeout=8000)

                    # Invite pending member Carol (built into MockGoogleOAuthServer)
                    alice.click("#btn-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member[open]", timeout=5000)
                    alice.fill("#input-admin-member-email", "carol.patel@example.com")
                    alice.fill("#input-admin-member-name", "Carol Patel")
                    alice.click("#btn-submit-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member", state="hidden", timeout=8000)

                    # Invite pending member Frank (will be removed later to verify disk cleanup)
                    alice.click("#btn-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member[open]", timeout=5000)
                    alice.fill("#input-admin-member-email", "frank@example.com")
                    alice.fill("#input-admin-member-name", "Frank Temp")
                    alice.click("#btn-submit-admin-add-member")
                    alice.wait_for_selector("#modal-admin-add-member", state="hidden", timeout=8000)

                    # 4. Verify Admin vs Non-Admin UI controls
                    assert alice.locator('#people-list button.avatar-trigger[data-avatar-target="member"]').count() == 1
                    assert alice.locator('#people-list button:not(.avatar-trigger)[data-avatar-target="member"]').count() == 1
                    assert alice.locator('#people-list button.avatar-trigger[data-avatar-target="managed_person"]').count() == 1
                    assert alice.locator('#people-list button:not(.avatar-trigger)[data-avatar-target="managed_person"]').count() == 1
                    assert alice.locator('#pending-members-list button.avatar-trigger[data-avatar-target="pending_member"]').count() == 2
                    assert alice.locator('#pending-members-list button:not(.avatar-trigger)[data-avatar-target="pending_member"]').count() == 2

                    # Non-admin Bob sees ZERO member/pending edit triggers!
                    bob.reload()
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(bob, "Circle Alpha")
                    open_people_tab(bob)
                    assert bob.locator('#people-list [data-avatar-target="member"]').count() == 0
                    assert bob.locator('#pending-members-list [data-avatar-target="pending_member"]').count() == 0
                    assert bob.locator('#people-list [data-avatar-target="self"]').count() == 2  # trigger + Photo btn

                    # Live role change: Alice promotes Bob to co-admin -> Bob gets member & pending triggers!
                    alice.locator('#people-list button[data-action="toggle-member-admin"]').first.click()
                    alice.wait_for_function(
                        "() => document.querySelectorAll('#people-list .role-badge--admin').length >= 1",
                        timeout=8000,
                    )
                    bob.reload()
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(bob, "Circle Alpha")
                    open_people_tab(bob)
                    assert bob.locator('#people-list button.avatar-trigger[data-avatar-target="member"]').count() == 1
                    assert bob.locator('#pending-members-list button.avatar-trigger[data-avatar-target="pending_member"]').count() == 2

                    # Alice demotes Bob -> Bob loses member & pending triggers!
                    alice.locator('#people-list button[data-action="toggle-member-admin"]').first.click()
                    alice.wait_for_function(
                        "() => document.querySelectorAll('#people-list .role-badge--admin').length === 0",
                        timeout=8000,
                    )
                    bob.reload()
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(bob, "Circle Alpha")
                    open_people_tab(bob)
                    assert bob.locator('#people-list [data-avatar-target="member"]').count() == 0
                    assert bob.locator('#pending-members-list [data-avatar-target="pending_member"]').count() == 0

                    # 5. Admin Alice sets circle photo for signed-in member Bob (via "Photo" button)
                    bob_photo_btn = alice.locator('#people-list button:not(.avatar-trigger)[data-avatar-target="member"]').first
                    bob_user_id = bob_photo_btn.get_attribute("data-avatar-id")
                    assert bob_user_id
                    bob_photo_btn.click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)

                    # Verify Bob's personal photo is shown as source and Remove button is HIDDEN (no group photo yet)
                    assert "Member's personal photo" in alice.locator("#avatar-modal-source-pill").inner_text()
                    assert alice.locator("#btn-avatar-remove").is_hidden()

                    # Verify invalid SVG rejection + live French re-translation
                    alice.set_input_files("#input-avatar-file", str(bad_svg))
                    alice.wait_for_selector("#avatar-modal-error:not([hidden])", timeout=5000)
                    assert alice.locator("#btn-avatar-save").is_disabled()
                    alice.evaluate(
                        """() => {
                            const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                            sel.value = 'fr';
                            sel.dispatchEvent(new Event('change', { bubbles: true }));
                        }"""
                    )
                    alice.wait_for_function("() => document.documentElement.lang === 'fr'", timeout=5000)
                    assert "Photo du cercle pour" in alice.locator("#modal-avatar-title").inner_text()
                    assert "Format non pris en charge" in alice.locator("#avatar-modal-error").inner_text()
                    alice.evaluate(
                        """() => {
                            const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                            sel.value = 'en';
                            sel.dispatchEvent(new Event('change', { bubbles: true }));
                        }"""
                    )
                    alice.wait_for_function("() => document.documentElement.lang === 'en'", timeout=5000)

                    # Stage photo without saving, close modal, open Carol's modal -> confirm ZERO stale state
                    alice.set_input_files("#input-avatar-file", str(bob_group_png_1))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-cancel")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=5000)

                    alice.locator('#pending-members-list button.avatar-trigger[data-avatar-target="pending_member"]').first.click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert alice.locator("#btn-avatar-save").is_disabled(), "Stale pending upload leaked across targets!"
                    assert alice.locator("#avatar-modal-error").is_hidden(), "Stale error leaked across targets!"
                    assert alice.locator("#avatar-modal-status").is_hidden(), "Stale status leaked across targets!"
                    alice.click("#btn-avatar-cancel")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=5000)

                    # Now upload Bob's Circle Alpha photo via Photo button & verify exact focus restoration!
                    alice.locator(f'#people-list button:not(.avatar-trigger)[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(bob_group_png_1))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)

                    # Verify focus returned to the exact "Photo" button (not avatar-trigger and not body!)
                    alice.wait_for_function("() => document.activeElement?.tagName === 'BUTTON'", timeout=3000)
                    focus_info = alice.evaluate(
                        """() => {
                            const el = document.activeElement;
                            return {
                                tag: el?.tagName,
                                isAvatarTrigger: el?.classList?.contains('avatar-trigger') || false,
                                target: el?.dataset?.avatarTarget || '',
                                id: el?.dataset?.avatarId || '',
                            };
                        }"""
                    )
                    assert focus_info["tag"] == "BUTTON", f"Focus lost: {focus_info}"
                    assert not focus_info["isAvatarTrigger"], f"Focus jumped to avatar-trigger instead of Photo btn: {focus_info}"
                    assert focus_info["target"] == "member" and focus_info["id"] == bob_user_id

                    assert len(count_disk_avatars(data_dir)) == 2  # bob personal + bob circle A
                    assert_no_exif_on_disk(data_dir)

                    bob_circle_a_src = alice.locator(
                        f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"] img'
                    ).get_attribute("src")
                    assert bob_circle_a_src and bob_circle_a_src.startswith("/api/avatars/avt_")
                    assert bob_circle_a_src != bob_personal_src

                    # Verify propagation across Group Bar strip, Subgroup Card, Group Wishlists, My Buying, and Group Status!
                    assert alice.locator(f'#group-members-list img[src="{bob_circle_a_src}"]').count() >= 1, (
                        "Group Bar member strip did not render Bob's Circle Alpha photo"
                    )
                    assert alice.locator(f'#subgroups-grid .subgroup-card img[src="{bob_circle_a_src}"]').count() >= 1, (
                        "Subgroup card did not render Bob's Circle Alpha photo"
                    )

                    alice.click("#tab-others-wishlists")
                    alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=5000)
                    assert alice.locator(f'#others-wishlists-container img[src="{bob_circle_a_src}"]').count() >= 1
                    assert alice.locator(f'#member-filter-bar img[src="{bob_circle_a_src}"]').count() >= 1
                    assert_all_visible_images_loaded(alice, "alice-others-wishlists")

                    # Claim Bob's wish deterministically so it appears in My Buying with Bob's Circle Alpha photo
                    alice.locator('#others-wishlists-container button[data-action="claim"]').first.click()
                    alice.wait_for_selector('#others-wishlists-container button[data-action="unclaim"]', timeout=8000)
                    alice.click("#tab-my-buying")
                    alice.wait_for_selector("#panel-my-buying", state="visible", timeout=5000)
                    assert alice.locator(f'#my-buying-list img[src="{bob_circle_a_src}"]').count() >= 1
                    assert_all_visible_images_loaded(alice, "alice-my-buying")

                    # Group Status shows Bob's Circle Alpha photo
                    alice.click("#tab-group-status")
                    alice.wait_for_selector("#panel-group-status", state="visible", timeout=5000)
                    assert alice.locator(f'#panel-group-status img[src="{bob_circle_a_src}"]').count() >= 1
                    assert_all_visible_images_loaded(alice, "alice-group-status")

                    # Cross-group isolation: Switch Alice to Circle Beta -> Bob MUST still have bob_personal_src!
                    select_group_by_name(alice, "Circle Beta")
                    open_people_tab(alice)
                    bob_circle_b_src = alice.locator(
                        f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"] img'
                    ).get_attribute("src")
                    assert bob_circle_b_src == bob_personal_src, (
                        f"Cross-group leak! Circle Beta showed {bob_circle_b_src}, expected {bob_personal_src}"
                    )

                    # Replace Bob's Circle Alpha photo -> 0 orphans on disk
                    select_group_by_name(alice, "Circle Alpha")
                    open_people_tab(alice)
                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert "Circle photo (set by admin)" in alice.locator("#avatar-modal-source-pill").inner_text()
                    assert alice.locator("#avatar-modal-context-note").is_visible()
                    assert alice.locator("#btn-avatar-remove").is_visible()

                    # Verify single-row desktop modal footer across en, fr, de while Remove Circle Photo is visible!
                    for footer_loc in ("en", "fr", "de"):
                        alice.evaluate(
                            """(loc) => {
                                const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                                sel.value = loc;
                                sel.dispatchEvent(new Event('change', { bubbles: true }));
                            }""",
                            footer_loc,
                        )
                        alice.wait_for_function("(loc) => document.documentElement.lang === loc", arg=footer_loc, timeout=5000)
                        footer_ys = alice.evaluate(
                            """() => {
                                const btns = Array.from(document.querySelectorAll('#modal-avatar .avatar-modal__footer button'))
                                    .filter(b => !b.hidden && b.offsetParent !== null);
                                return btns.map(b => Math.round(b.getBoundingClientRect().top));
                            }"""
                        )
                        assert len(footer_ys) == 3, f"Expected 3 visible footer buttons in {footer_loc}: {footer_ys}"
                        assert max(footer_ys) - min(footer_ys) <= 4, (
                            f"Desktop modal footer wrapped onto multiple rows in {footer_loc}: {footer_ys}"
                        )
                    alice.evaluate(
                        """() => {
                            const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                            sel.value = 'en';
                            sel.dispatchEvent(new Event('change', { bubbles: true }));
                        }"""
                    )
                    alice.wait_for_function("() => document.documentElement.lang === 'en'", timeout=5000)

                    alice.set_input_files("#input-avatar-file", str(bob_group_png_2))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 2, "Replacement left an orphan file!"
                    bob_circle_a_src_2 = alice.locator(
                        f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"] img'
                    ).get_attribute("src")
                    assert bob_circle_a_src_2 != bob_circle_a_src and bob_circle_a_src_2 != bob_personal_src

                    # Admin clicks #btn-avatar-remove on Bob -> reverts to Bob's personal photo & disk count -1!
                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.click("#btn-avatar-remove")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 1
                    assert alice.locator(
                        f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"] img'
                    ).get_attribute("src") == bob_personal_src

                    # Alice re-sets Bob's Circle Alpha photo so Bob can exercise GDPR Art. 21 self-remove UI
                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(bob_group_png_2))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 2

                    # 6. GDPR Art. 21 self-remove UI: Non-admin Bob removes Circle Alpha photo on himself!
                    bob.reload()
                    bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(bob, "Circle Alpha")
                    # Bob's header pill STILL shows bob_personal_src!
                    assert bob.locator("#user-profile-avatar img").get_attribute("src") == bob_personal_src
                    open_people_tab(bob)
                    bob.locator('#people-list button:not(.avatar-trigger)[data-avatar-target="self"]').click()
                    bob.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert bob.locator("#avatar-modal-context-note").is_visible()
                    assert bob.locator("#btn-avatar-remove-self-group").is_visible()
                    bob.click("#btn-avatar-remove-self-group")
                    bob.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 1  # only bob_personal remains!
                    assert bob.locator('#people-list button.avatar-trigger[data-avatar-target="self"] img').get_attribute("src") == bob_personal_src

                    # Alice re-sets Bob's Circle Alpha photo and keeps it for restart persistence & modal layout tests
                    alice.reload()
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(alice, "Circle Alpha")
                    open_people_tab(alice)
                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(bob_group_png_2))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    bob_circle_a_final_src = alice.locator(
                        f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"] img'
                    ).get_attribute("src")
                    assert len(count_disk_avatars(data_dir)) == 2

                    # 7. Admin sets photo for Non-Login Managed Person Leo via new explicit "Photo" button
                    alice.locator('#people-list button:not(.avatar-trigger)[data-avatar-target="managed_person"]').first.click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(leo_png))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    leo_src = alice.locator('#people-list button.avatar-trigger[data-avatar-target="managed_person"] img').first.get_attribute("src")
                    assert leo_src and leo_src.startswith("/api/avatars/avt_")
                    assert len(count_disk_avatars(data_dir)) == 3

                    # 8. Admin sets photos for Pending Members Carol & Frank (no login yet!)
                    carol_row = alice.locator("#pending-members-list .person-row", has_text="Carol Patel")
                    carol_row.locator('button.avatar-trigger[data-avatar-target="pending_member"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(carol_pending_png))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 4

                    # Admin clicks #btn-avatar-remove on pending member Carol -> row stays with initials, disk count -1!
                    carol_row.locator('button.avatar-trigger[data-avatar-target="pending_member"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert alice.locator("#btn-avatar-remove").is_visible()
                    alice.click("#btn-avatar-remove")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 3
                    assert carol_row.count() == 1
                    assert carol_row.locator("img").count() == 0, "Pending member row should show initials after photo removal"

                    # Re-upload Carol's pending photo for promotion check
                    carol_row.locator('button.avatar-trigger[data-avatar-target="pending_member"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(carol_pending_png))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    carol_pending_src = carol_row.locator("img").get_attribute("src")
                    assert carol_pending_src and carol_pending_src.startswith("/api/avatars/avt_")
                    assert len(count_disk_avatars(data_dir)) == 4

                    # Verify Carol's pending photo renders in Group Status pending section too!
                    alice.click("#tab-group-status")
                    alice.wait_for_selector("#panel-group-status", state="visible", timeout=5000)
                    assert alice.locator(f'#panel-group-status img[src="{carol_pending_src}"]').count() >= 1
                    assert_all_visible_images_loaded(alice, "alice-group-status-pending")

                    # Upload photo for Frank, then remove pending member Frank -> disk file wiped!
                    open_people_tab(alice)
                    frank_row = alice.locator("#pending-members-list .person-row", has_text="Frank Temp")
                    frank_row.locator('button:not(.avatar-trigger)[data-avatar-target="pending_member"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    alice.set_input_files("#input-avatar-file", str(frank_pending_png))
                    alice.wait_for_selector("#btn-avatar-save:not([disabled])", timeout=5000)
                    alice.click("#btn-avatar-save")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=8000)
                    assert len(count_disk_avatars(data_dir)) == 5

                    frank_row.locator('button[data-action="remove-pending-member"]').click()
                    alice.wait_for_function(
                        "() => !document.getElementById('pending-members-list').textContent.includes('Frank Temp')",
                        timeout=8000,
                    )
                    assert len(count_disk_avatars(data_dir)) == 4, "Removing pending member left orphan avatar on disk!"

                    # 9. Carol signs in via Mock Google OAuth -> auto-claims invite & promotes pending avatar!
                    ctx_carol = create_context(browser, viewport={"width": 1440, "height": 900})
                    carol = ctx_carol.new_page()
                    tracker_carol = PageErrorTracker(carol, "carol")
                    sign_in_via_google_oauth(carol, server.base_url, "carol", "Carol Patel")
                    dismiss_cookie_banner(carol, accept=False)
                    carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    open_people_tab(carol)
                    assert carol.locator(f'#people-list img[src="{carol_pending_src}"]').count() >= 1
                    assert "Carol Patel" not in (carol.locator("#pending-members-list").inner_text() if carol.locator("#pending-members-list").count() else "")
                    carol_header_img = carol.locator("#user-profile-avatar img")
                    if carol_header_img.count() > 0:
                        assert carol_header_img.first.get_attribute("src") != carol_pending_src, (
                            "Group-scoped promoted pending photo leaked into Carol's global header!"
                        )
                    assert_all_visible_images_loaded(carol, "carol-promoted-avatar")
                    assert len(count_disk_avatars(data_dir)) == 4  # exact conservation, 0 orphans!
                    assert_no_exif_on_disk(data_dir)

                    # 10. 6-locale parity, Arabic RTL, High Contrast AAA, 130% text scale + reading spacing, and Mobile 390px
                    alice.reload()
                    alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                    select_group_by_name(alice, "Circle Alpha")
                    open_people_tab(alice)
                    assert alice.locator(f'#people-list img[src="{carol_pending_src}"]').count() >= 1

                    for loc in LOCALES:
                        switch_locale(alice, loc)
                        assert_no_horizontal_overflow(alice, f"desktop-people-{loc}")
                        if loc == "ar":
                            assert alice.evaluate("() => document.documentElement.dir === 'rtl'")
                            # Open modal in Arabic RTL with Remove Circle Photo visible -> 0px overflow
                            alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                            alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                            assert alice.locator("#btn-avatar-remove").is_visible()
                            assert_no_horizontal_overflow(alice, "desktop-modal-ar-rtl")
                            alice.click("#btn-avatar-cancel")
                            alice.wait_for_selector("#modal-avatar", state="hidden", timeout=5000)

                    # High-contrast AAA + 130% text scale + enhanced reading spacing check with open member avatar modal
                    switch_locale(alice, "en")
                    alice.evaluate(
                        """() => {
                            document.documentElement.setAttribute('data-contrast', 'high');
                            document.documentElement.setAttribute('data-text-scale', '130');
                            document.documentElement.setAttribute('data-reading-spacing', 'true');
                        }"""
                    )
                    assert_no_horizontal_overflow(alice, "desktop-hc-130-spacing-people")
                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert alice.locator("#btn-avatar-remove").is_visible()
                    assert_no_horizontal_overflow(alice, "desktop-hc-130-spacing-modal")
                    alice.click("#btn-avatar-cancel")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=5000)
                    alice.evaluate(
                        """() => {
                            document.documentElement.removeAttribute('data-contrast');
                            document.documentElement.removeAttribute('data-text-scale');
                            document.documentElement.removeAttribute('data-reading-spacing');
                        }"""
                    )

                    # Mobile 390x844 overflow, open modal overflow, & >= 44x44 touch targets (BOTH trigger & Photo button!)
                    alice.set_viewport_size({"width": 390, "height": 844})
                    alice.wait_for_timeout(150)
                    assert_no_horizontal_overflow(alice, "mobile-390-people")
                    hit_targets = alice.evaluate(
                        """() => {
                            const btns = Array.from(document.querySelectorAll(
                                '#panel-people-families button.avatar-trigger, #panel-people-families button:not(.avatar-trigger)[data-avatar-target]'
                            )).filter(b => b.offsetParent !== null);
                            return btns.map(b => {
                                const r = b.getBoundingClientRect();
                                return {
                                    cls: b.className,
                                    target: b.dataset.avatarTarget || '',
                                    w: Math.round(r.width),
                                    h: Math.round(r.height),
                                };
                            });
                        }"""
                    )
                    assert hit_targets and all(m["w"] >= 44 and m["h"] >= 44 for m in hit_targets), (
                        f"Touch target < 44px on mobile: {hit_targets}"
                    )

                    alice.locator(f'#people-list button.avatar-trigger[data-avatar-target="member"][data-avatar-id="{bob_user_id}"]').click()
                    alice.wait_for_selector("#modal-avatar[open]", timeout=5000)
                    assert alice.locator("#btn-avatar-remove").is_visible()
                    assert_no_horizontal_overflow(alice, "mobile-390-modal-open")
                    alice.click("#btn-avatar-cancel")
                    alice.wait_for_selector("#modal-avatar", state="hidden", timeout=5000)

                    # Zero external media requests under Reject Non-Essential cookies
                    assert len(external_media_reqs) == 0, f"Unexpected external requests: {external_media_reqs}"

                    # 11. Hard Rust server restart persistence on same DATA_DIR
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
                    select_group_by_name(alice, "Circle Alpha")
                    open_people_tab(alice)
                    assert alice.locator(f'#people-list img[src="{bob_circle_a_final_src}"]').count() >= 1
                    assert alice.locator(f'#people-list img[src="{leo_src}"]').count() >= 1
                    assert alice.locator(f'#people-list img[src="{carol_pending_src}"]').count() >= 1
                    assert_all_visible_images_loaded(alice, "alice-after-restart")

                    tracker_alice.assert_clean()
                    tracker_bob.assert_clean()
                    tracker_carol.assert_clean()

                    ctx_carol.close()
                    ctx_bob.close()
                    ctx_alice.close()
                finally:
                    browser.close()
        finally:
            server.stop()
            oauth.stop()

    print("PASS: test_admin_group_avatars E2E suite completed with zero flaws!")


if __name__ == "__main__":
    run_admin_group_avatar_e2e()
