"""
HD v2 Feature Demo Video Recorder & 3x3 Storyboard Generator for "A Present For All".

Produces:
  1. proofs/demo_v2_features_workflow.webm & proofs/demo_v2_features_workflow.mp4 (1280x800 H.264)
     Complete human-paced multi-user v2 journey:
       Creating Circle (EUR) -> People & Families (Subgroups, Child Leo without email,
       Grandma Elena with email, Bob contact email, 1-click assignments) ->
       URL Price Auto-Fill (€68.00) -> Child Leo's Gift (€42.50) & Shared Household Gift (€55.00) ->
       Bob claiming across Alice, Leo & Rivera Household ->
       Bob setting Total (€220) & Per-Family (€150 / €100) Budgets (live Over Budget + On Track) ->
       Carol seeing locked 'Claimed by Bob Chen' across all 3 ->
       Alice returning to My Wishlist proving Surprise Shield on BOTH personal & shared household wishes!
  2. proofs/v2_video_story_keyframes.png
     3x3 editorial storyboard contact sheet of key moments (dedicated bottom narration bar, zero toast collisions).
  3. proofs/demo_v2_mobile_responsive.webm & proofs/demo_v2_mobile_responsive.mp4 (390x844 H.264)
     Smooth mobile responsive walkthrough across ALL 4 tabs (My Wishlist, Group Wishlists,
     Shopping & Budgets, People & Families) proving 0px horizontal overflow & >= 44px touch targets.

Run directly:
  python3 tests/e2e/record_v2_demo_videos.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer


def set_video_caption(page: Page, step_badge: str, message: str) -> None:
    """Inject a dedicated full-width bottom narration bar & lift toasts above it (video only)."""
    page.evaluate(
        """([badge, msg]) => {
            if (!document.getElementById('__e2e_video_caption_css__')) {
                const style = document.createElement('style');
                style.id = '__e2e_video_caption_css__';
                style.textContent = `
                    #toast-container {
                        bottom: 58px !important;
                        right: 18px !important;
                    }
                    body {
                        padding-bottom: 220px !important;
                    }
                `;
                document.head.appendChild(style);
            }

            let bar = document.getElementById('__e2e_video_caption__');
            if (!bar) {
                bar = document.createElement('div');
                bar.id = '__e2e_video_caption__';
                Object.assign(bar.style, {
                    position: 'fixed',
                    left: '0',
                    right: '0',
                    bottom: '0',
                    height: '44px',
                    zIndex: '2147483647',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '12px',
                    padding: '0 20px',
                    background: 'rgba(30, 27, 24, 0.96)',
                    color: '#FAF7F2',
                    fontFamily: '"Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
                    fontSize: '13.5px',
                    fontWeight: '500',
                    lineHeight: '1.25',
                    borderTop: '1px solid rgba(250, 247, 242, 0.14)',
                    pointerEvents: 'none',
                    letterSpacing: '0.01em',
                    boxSizing: 'border-box',
                });
                const badgeEl = document.createElement('span');
                badgeEl.id = '__e2e_video_caption_badge__';
                Object.assign(badgeEl.style, {
                    background: '#B8421B',
                    color: '#FFFFFF',
                    padding: '3px 10px',
                    borderRadius: '9999px',
                    fontSize: '11px',
                    fontWeight: '700',
                    letterSpacing: '0.06em',
                    textTransform: 'uppercase',
                    whiteSpace: 'nowrap',
                    flexShrink: '0',
                });
                const textEl = document.createElement('span');
                textEl.id = '__e2e_video_caption_text__';
                Object.assign(textEl.style, {
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                });
                bar.appendChild(badgeEl);
                bar.appendChild(textEl);
                document.body.appendChild(bar);
            }
            document.getElementById('__e2e_video_caption_badge__').textContent = badge;
            document.getElementById('__e2e_video_caption_text__').textContent = msg;
        }""",
        [step_badge, message],
    )


def convert_webm_to_mp4(webm_path: Path, mp4_path: Path) -> None:
    """Transcode Playwright WebM to widely compatible H.264 MP4 with faststart."""
    ffmpeg = shutil.which("ffmpeg")
    assert ffmpeg, "ffmpeg is required to transcode videos to H.264 MP4"
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-i",
            str(webm_path),
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-vf",
            "pad=ceil(iw/2)*2:ceil(ih/2)*2",
            "-crf",
            "20",
            "-preset",
            "medium",
            "-movflags",
            "+faststart",
            str(mp4_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _load_font(size: int, bold: bool = False, serif: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    if serif:
        candidates = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
        ]
    else:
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
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def build_keyframe_contact_sheet(frames: list[tuple[str, Path]], out_path: Path) -> None:
    """Compose a crisp 3x3 editorial storyboard contact sheet from recorded v2 keyframes."""
    cols = 3
    rows = (len(frames) + cols - 1) // cols
    thumb_w, thumb_h = 560, 350
    pad = 24
    header_h = 88
    caption_h = 42
    cell_h = thumb_h + caption_h

    canvas_w = pad + cols * (thumb_w + pad)
    canvas_h = header_h + pad + rows * (cell_h + pad)
    sheet = Image.new("RGB", (canvas_w, canvas_h), "#FAF7F2")
    draw = ImageDraw.Draw(sheet)

    font_title = _load_font(27, bold=True, serif=True)
    font_sub = _load_font(14, bold=False)
    font_cap = _load_font(13, bold=True)

    draw.rectangle([0, 0, canvas_w, header_h], fill="#1E1B18")
    draw.text(
        (pad, 16),
        "A Present For All v2 — Full Multi-User Feature Storyboard",
        fill="#FAF7F2",
        font=font_title,
    )
    draw.text(
        (pad, 54),
        "EUR Gift Prices & URL Auto-Fill · Families & Children (No Login) · Optional Emails · Private Budgets · Subgroup Surprise Shield",
        fill="#D4C9B8",
        font=font_sub,
    )

    for idx, (label, img_path) in enumerate(frames):
        r, c = divmod(idx, cols)
        x = pad + c * (thumb_w + pad)
        y = header_h + pad + r * (cell_h + pad)

        draw.rounded_rectangle(
            [x - 2, y - 2, x + thumb_w + 2, y + cell_h + 2],
            radius=12,
            fill="#FFFFFF",
            outline="#D4C9B8",
            width=2,
        )
        with Image.open(img_path) as im:
            resized = im.convert("RGB").resize((thumb_w, thumb_h), Image.Resampling.LANCZOS)
            sheet.paste(resized, (x, y))

        draw.rectangle([x, y + thumb_h, x + thumb_w, y + cell_h], fill="#F3EDE3")
        draw.text((x + 12, y + thumb_h + 12), label, fill="#1E1B18", font=font_cap)

    sheet.save(out_path, format="PNG")


def _scroll_element_near_top(page: Page, selector: str, offset_px: int = 86) -> None:
    page.evaluate(
        """([sel, off]) => {
            const el = document.querySelector(sel);
            if (!el) return;
            const y = el.getBoundingClientRect().top + window.scrollY - off;
            window.scrollTo({ top: Math.max(0, y), behavior: 'instant' });
        }""",
        [selector, offset_px],
    )
    page.wait_for_timeout(150)


def record_desktop_v2_workflow(
    browser,
    rust_server: RustAppServer,
    store_server: MockStoreServer,
    raw_video_dir: Path,
    keyframes_dir: Path,
) -> tuple[Path, list[tuple[str, Path]]]:
    """Record 1280x800 HD video covering every v2 feature end-to-end."""
    keyframes: list[tuple[str, Path]] = []

    def snap_keyframe(slug: str, label: str, page: Page) -> None:
        page.evaluate("() => document.getElementById('toast-container')?.replaceChildren()")
        page.wait_for_timeout(120)
        out = keyframes_dir / f"{slug}.png"
        page.screenshot(path=str(out))
        keyframes.append((label, out))

    ctx = create_context(browser, {"width": 1280, "height": 800}, record_video_dir=raw_video_dir)
    page = ctx.new_page()
    tracker = PageErrorTracker(page, "video-v2-desktop")

    # 1. Alice signs in & creates EUR circle
    page.goto(rust_server.base_url, wait_until="networkidle")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    set_video_caption(page, "1 / 9 · Sign In", "Alice signs in via Google OAuth2 + PKCE to create a EUR gift circle")
    page.wait_for_timeout(900)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-alice"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-alice"]')
    page.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)

    page.click("#btn-empty-create-group")
    page.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
    page.fill("#input-group-name", "Winter Holiday Circle")
    page.select_option("#select-group-currency", "EUR")
    page.fill("#input-group-desc", "Family & friends exchange — EUR prices, kids & private budgets")
    set_video_caption(page, "1 / 9 · Create Circle (EUR)", "Creating 'Winter Holiday Circle' with Euro (€) currency for prices & budgets")
    page.wait_for_timeout(900)
    snap_keyframe("01_create_eur_circle", "1. Create Gift Circle with EUR (€) Currency", page)

    page.click("#btn-submit-group")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    invite_code = page.locator("#group-invite-code").text_content().strip()

    # Pre-join Bob & Carol quickly via separate background contexts so Bob is in the roster for contact email + assignment!
    ctx_bg_bob = create_context(browser, {"width": 1280, "height": 800})
    bg_bob = ctx_bg_bob.new_page()
    bg_bob.goto(rust_server.base_url, wait_until="domcontentloaded")
    bg_bob.click("#btn-google-signin")
    bg_bob.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
    bg_bob.click('[data-testid="oauth-user-bob"]')
    bg_bob.wait_for_selector("#btn-empty-join-group", state="visible", timeout=10000)
    bg_bob.click("#btn-empty-join-group")
    bg_bob.fill("#input-invite-code", invite_code)
    bg_bob.click("#btn-submit-join")
    bg_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    ctx_bg_bob.close()

    ctx_bg_carol = create_context(browser, {"width": 1280, "height": 800})
    bg_carol = ctx_bg_carol.new_page()
    bg_carol.goto(rust_server.base_url, wait_until="domcontentloaded")
    bg_carol.click("#btn-google-signin")
    bg_carol.wait_for_selector('[data-testid="oauth-user-carol"]', state="visible", timeout=10000)
    bg_carol.click('[data-testid="oauth-user-carol"]')
    bg_carol.wait_for_selector("#btn-empty-join-group", state="visible", timeout=10000)
    bg_carol.click("#btn-empty-join-group")
    bg_carol.fill("#input-invite-code", invite_code)
    bg_carol.click("#btn-submit-join")
    bg_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    ctx_bg_carol.close()

    # 2. People & Families: Subgroups, Child Leo (no email), Grandma Elena (email), Bob contact email, assignments
    page.reload(wait_until="networkidle")
    page.click("#tab-people-families")
    page.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
    set_video_caption(page, "2 / 9 · People & Families", "Creating family subgroups, adding Child Leo (no email) & Grandma Elena")

    # Create subgroups
    page.click("#btn-new-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
    page.fill("#input-subgroup-name", "The Rivera Household")
    page.fill("#input-subgroup-desc", "Alice, Leo & Grandma Elena")
    page.click("#btn-save-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)

    page.click("#btn-new-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
    page.fill("#input-subgroup-name", "The Chen Family")
    page.fill("#input-subgroup-desc", "Bob's household")
    page.click("#btn-save-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)

    rivera_sg_id = page.locator(
        '#subgroups-grid .subgroup-card:has-text("The Rivera Household")'
    ).get_attribute("data-subgroup-id")
    chen_sg_id = page.locator(
        '#subgroups-grid .subgroup-card:has-text("The Chen Family")'
    ).get_attribute("data-subgroup-id")

    # Add Child Leo (no email)
    page.click("#btn-add-managed-person")
    page.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
    page.fill("#input-person-name", "Leo Rivera")
    page.fill("#input-person-notes", "Age 6 · loves wooden trains & space")
    page.select_option("#select-person-subgroup", rivera_sg_id)
    page.wait_for_timeout(500)
    page.click("#btn-save-person")
    page.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)

    # Add Grandma Elena (with optional email)
    page.click("#btn-add-managed-person")
    page.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
    page.fill("#input-person-name", "Grandma Elena")
    page.fill("#input-person-email", "elena@example.com")
    page.fill("#input-person-notes", "Loves botanical art & herbal teas")
    page.select_option("#select-person-subgroup", rivera_sg_id)
    page.click("#btn-save-person")
    page.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)

    # Add optional contact email to Bob Chen & assign Alice/Bob to subgroups
    bob_row = page.locator('#people-list .person-row:has-text("Bob Chen")')
    bob_row.locator('[data-action="edit-member-email"]').click()
    page.wait_for_selector("#modal-member-email[open]", state="visible", timeout=10000)
    page.fill("#input-member-contact-email", "bob.family@example.com")
    page.click("#btn-save-member-email")
    page.wait_for_selector("#modal-member-email[open]", state="hidden", timeout=10000)

    page.locator(
        '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
    ).select_option(rivera_sg_id)
    page.locator(
        '#subgroups-grid .subgroup-card:has-text("The Rivera Household") .member-chip:has-text("Alice Rivera")'
    ).wait_for(state="visible", timeout=10000)
    page.locator(
        '#people-list .person-row:has-text("Bob Chen") select[data-action="assign-subgroup"]'
    ).select_option(chen_sg_id)
    page.locator(
        '#subgroups-grid .subgroup-card:has-text("The Chen Family") .member-chip:has-text("Bob Chen")'
    ).wait_for(state="visible", timeout=10000)

    _scroll_element_near_top(page, "#subgroups-section", offset_px=112)
    set_video_caption(page, "2 / 9 · Families & People", "Subgroups, Child Leo (No email), Grandma Elena & Bob's optional contact email ready")
    page.wait_for_timeout(1200)
    snap_keyframe("02_people_families", "2. People & Families: Subgroups, Kids & Emails", page)

    # 3. URL Price Auto-Fill (€68.00) on My Wishlist
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#tab-my-wishlist")
    page.wait_for_selector("#add-present-form", state="visible", timeout=10000)
    _scroll_element_near_top(page, "#add-present-form", offset_px=82)
    set_video_caption(page, "3 / 9 · URL Price Auto-Fill", "Alice pastes a store link — name, photo & €68.00 price auto-fill from JSON-LD")
    page.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
    page.wait_for_timeout(400)
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-price')?.value?.trim() === '68.00'""",
        timeout=10000,
    )
    page.wait_for_function(
        """() => {
            const img = document.querySelector('#preview-present-image-box img');
            return img && img.complete && img.naturalWidth > 0;
        }""",
        timeout=10000,
    )
    page.wait_for_timeout(1100)
    snap_keyframe("03_url_price_autofill", "3. URL Auto-Fill: Title, Photo & €68.00 Price", page)

    page.click("#btn-add-present")
    page.locator('#my-wishlist-grid .present-card__title:has-text("Ceramic Pour-Over")').wait_for(
        state="visible", timeout=10000
    )

    # Add Merino Throw (€95.00 via OpenGraph product:price:amount)
    page.fill("#input-present-url", store_server.product_url("merino-throw-blanket"))
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-price')?.value?.trim() === '95.00'""",
        timeout=10000,
    )
    page.click("#btn-add-present")
    page.locator('#my-wishlist-grid .present-card__title:has-text("Merino Wool Throw")').wait_for(
        state="visible", timeout=10000
    )

    # 4. Add Child Leo's Gift (€42.50) & Shared Rivera Household Gift (€55.00)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#tab-people-families")
    page.wait_for_selector("#panel-people-families", state="visible", timeout=10000)

    leo_row = page.locator('#people-list .person-row:has-text("Leo Rivera")')
    leo_row.locator('[data-action="add-for-target"]').click()
    page.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
    page.fill("#input-target-present-url", store_server.product_url("wooden-train-set"))
    page.click("#btn-target-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-target-present-price')?.value?.trim() === '42.50'""",
        timeout=10000,
    )
    set_video_caption(page, "4 / 9 · Child & Family Gifts", "Adding €42.50 Nordic Beechwood Train Set for Child Leo (No login)")
    page.wait_for_timeout(1000)
    snap_keyframe("04_child_gift_modal", "4. Add Priced Gift for Non-Login Child Leo (€42.50)", page)
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)

    rivera_card = page.locator('#subgroups-grid .subgroup-card:has-text("The Rivera Household")')
    rivera_card.locator('[data-action="add-for-target"]').click()
    page.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
    page.fill("#input-target-present-url", store_server.product_url("board-game-bundle"))
    page.click("#btn-target-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-target-present-price')?.value?.trim() === '55.00'""",
        timeout=10000,
    )
    set_video_caption(page, "4 / 9 · Shared Family Gift", "Adding €55.00 Board Game Trio for The Rivera Household (Shared Unit)")
    page.wait_for_timeout(800)
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)

    # 5. Switch to Bob Chen -> Claim Rivera Shared (€55) + Leo's Train (€42.50) + Alice's Pour-Over (€68)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-bob"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    page.click("#tab-others-wishlists")
    page.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
    set_video_caption(page, "5 / 9 · Bob Claims Across Units", "Bob claims Shared Family Gift (€55), Child Leo's Train (€42.50) & Alice's Kettle (€68)")
    for title_part in (
        "Fireside Family Board Game Trio",
        "Nordic Beechwood Train Set",
        "Handcrafted Ceramic Pour-Over Coffee Set",
    ):
        card = page.locator(f'.present-card:has-text("{title_part}")')
        card.locator('[data-action="claim"]').click()
        card.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

    _scroll_element_near_top(page, ".recipient-section", offset_px=82)
    page.wait_for_timeout(1100)
    snap_keyframe("05_bob_claims_units", "5. Bob Claims Shared Family, Child & Member Gifts", page)

    # 6. Bob sets Total (€220) & Per-Family (€150 Rivera / €100 Chen) Private Budgets
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#tab-my-buying")
    page.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
    page.locator('.budget-empty [data-action="open-edit-budgets"]').click()
    page.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
    page.fill("#input-total-budget", "220.00")
    page.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
    page.fill(f"#input-subgroup-budget-{chen_sg_id}", "100.00")
    set_video_caption(page, "6 / 9 · Private Budgets", "Bob sets strictly private caps: €220 Total · €150 Rivera · €100 Chen")
    page.wait_for_timeout(1000)
    snap_keyframe("06_bob_budget_modal", "6. Private Total & Per-Family Budgets Modal", page)
    page.click("#btn-save-budgets")
    page.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

    # Mark Ceramic Pour-Over as Purchased
    page.locator('#my-buying-list .buying-item:has-text("Ceramic Pour-Over") [data-action="toggle-purchase"]').click()
    page.locator('#my-buying-list .buying-item:has-text("Ceramic Pour-Over") [aria-pressed="true"]').wait_for(
        state="visible", timeout=10000
    )
    _scroll_element_near_top(page, ".workspace-tabs", offset_px=82)
    set_video_caption(page, "7 / 9 · Live Budget Tracking", "Dual-segment bars: Total €165.50/€220 (On track) · Rivera €165.50/€150 (Over budget)")
    page.wait_for_timeout(1300)
    snap_keyframe("07_bob_budget_dashboard", "7. Shopping & Budgets: Dual-Segment Bars & Live Status", page)

    # 8. Switch to Carol Patel -> Sees locked 'Claimed by Bob Chen' across Rivera shared, Leo & Alice!
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-carol"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-carol"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    page.click("#tab-others-wishlists")
    page.wait_for_selector('.status-badge:has-text("Claimed by Bob Chen")', state="visible", timeout=10000)
    merino = page.locator('.present-card:has-text("Woven Merino Wool Throw Blanket")')
    merino.locator('[data-action="claim"]').click()
    merino.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

    page.evaluate(
        """() => {
            const secs = Array.from(document.querySelectorAll('.recipient-section'));
            const target = secs.find(s => (s.textContent || '').includes('Shared for The Rivera Household')) || secs[0];
            if (!target) return;
            const y = target.getBoundingClientRect().top + window.scrollY - 82;
            window.scrollTo({ top: Math.max(0, y), behavior: 'instant' });
        }"""
    )
    page.wait_for_timeout(150)
    set_video_caption(page, "8 / 9 · Zero Duplicates", "Carol sees locked 'Claimed by Bob Chen' on Rivera Shared, Leo's Train & Alice's Kettle")
    page.wait_for_timeout(1200)
    snap_keyframe("08_carol_locked_coordination", "8. Carol Sees Locked Claims on Family & Child Gifts", page)

    # 9. Return to Alice -> Prove Generalized Surprise Shield on BOTH Personal & Shared Household Wishes!
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-alice"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-alice"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    page.click("#tab-my-wishlist")
    page.wait_for_selector("#my-subgroup-wishlist-section", state="visible", timeout=10000)
    set_video_caption(
        page,
        "9 / 9 · Subgroup Surprise Shield",
        "Alice returns to My Wishlist — ZERO buyer/claim spoilers on BOTH personal & shared family wishes!",
    )
    page.evaluate("() => { document.body.style.setProperty('padding-bottom', '380px', 'important'); }")
    _scroll_element_near_top(page, "#my-subgroup-wishlist-title", offset_px=82)
    page.wait_for_timeout(1400)
    snap_keyframe("09_alice_subgroup_shield", "9. Alice Blind on Personal & Shared Family Wishes", page)

    tracker.assert_clean()
    video_path = Path(page.video.path())
    ctx.close()
    return video_path, keyframes


def record_mobile_v2_video(
    browser,
    rust_server: RustAppServer,
    raw_video_dir: Path,
) -> Path:
    """Record 390x844 mobile walkthrough across ALL 4 tabs proving 0px overflow & >= 44px targets."""
    ctx = create_context(browser, {"width": 390, "height": 844}, record_video_dir=raw_video_dir)
    page = ctx.new_page()
    tracker = PageErrorTracker(page, "video-v2-mobile")

    page.goto(rust_server.base_url, wait_until="networkidle")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-bob"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    # Tab 1: My Wishlist
    assert_no_horizontal_overflow(page, "mobile-v2-tab1")
    set_video_caption(page, "1/4 · My Wishlist", "2×2 mobile tab bar · >=44px targets · 0px overflow")
    page.wait_for_timeout(1200)

    # Tab 2: Group Wishlists
    page.click("#tab-others-wishlists")
    page.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-v2-tab2")
    set_video_caption(page, "2/4 · Group Wishlists", "Shared Family & Child Leo · Zero budget spoilers")
    page.wait_for_timeout(1000)
    _scroll_element_near_top(page, ".recipient-section", offset_px=16)
    page.wait_for_timeout(1200)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.wait_for_timeout(300)

    # Tab 3: Shopping & Budgets
    page.click("#tab-my-buying")
    page.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-v2-tab3")
    set_video_caption(page, "3/4 · Shopping & Budgets", "Private Total & Per-Family Budgets on 390px mobile")
    page.wait_for_timeout(1000)
    _scroll_element_near_top(page, "#budget-overview-card", offset_px=16)
    page.wait_for_timeout(1200)
    _scroll_element_near_top(page, "#my-buying-summary", offset_px=16)
    page.wait_for_timeout(1100)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.wait_for_timeout(300)

    # Tab 4: People & Families
    page.click("#tab-people-families")
    page.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-v2-tab4")
    set_video_caption(page, "4/4 · People & Families", "Subgroups, Non-Login Kids & Contact Emails · 0px overflow")
    page.wait_for_timeout(1000)
    _scroll_element_near_top(page, "#subgroups-section", offset_px=16)
    page.wait_for_timeout(1100)
    _scroll_element_near_top(page, "#people-section", offset_px=16)
    page.wait_for_timeout(1200)

    tracker.assert_clean()
    video_path = Path(page.video.path())
    ctx.close()
    return video_path


def main() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    tmp_dir = tempfile.TemporaryDirectory(prefix="apresentforall-v2-video-")
    tmp_root = Path(tmp_dir.name)
    data_dir = tmp_root / "data"
    raw_desktop_dir = tmp_root / "raw_desktop"
    raw_mobile_dir = tmp_root / "raw_mobile"
    keyframes_dir = tmp_root / "keyframes"
    keyframes_dir.mkdir(parents=True, exist_ok=True)

    rust_server = RustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
    ).start()

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            print("[1/2] Recording HD v2 Desktop Features Workflow Video (1280x800)...", flush=True)
            desktop_webm_raw, keyframes = record_desktop_v2_workflow(
                browser, rust_server, store_server, raw_desktop_dir, keyframes_dir
            )
            desktop_webm_out = PROOFS_DIR / "demo_v2_features_workflow.webm"
            desktop_mp4_out = PROOFS_DIR / "demo_v2_features_workflow.mp4"
            shutil.copy2(desktop_webm_raw, desktop_webm_out)
            convert_webm_to_mp4(desktop_webm_out, desktop_mp4_out)

            storyboard_out = PROOFS_DIR / "v2_video_story_keyframes.png"
            build_keyframe_contact_sheet(keyframes, storyboard_out)
            print(f"  -> Saved {desktop_webm_out}", flush=True)
            print(f"  -> Saved {desktop_mp4_out}", flush=True)
            print(f"  -> Saved {storyboard_out}", flush=True)

            print("[2/2] Recording HD v2 Mobile 4-Tab Responsive Video (390x844)...", flush=True)
            mobile_webm_raw = record_mobile_v2_video(browser, rust_server, raw_mobile_dir)
            mobile_webm_out = PROOFS_DIR / "demo_v2_mobile_responsive.webm"
            mobile_mp4_out = PROOFS_DIR / "demo_v2_mobile_responsive.mp4"
            shutil.copy2(mobile_webm_raw, mobile_webm_out)
            convert_webm_to_mp4(mobile_webm_out, mobile_mp4_out)
            print(f"  -> Saved {mobile_webm_out}", flush=True)
            print(f"  -> Saved {mobile_mp4_out}", flush=True)

            browser.close()
    finally:
        rust_server.stop()
        oauth_server.stop()
        store_server.stop()
        tmp_dir.cleanup()

    print("\nALL v2 HD VIDEOS & STORYBOARD GENERATED SUCCESSFULLY!", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
