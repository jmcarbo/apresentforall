"""
HD Demo Video Recorder & Keyframe Contact Sheet Generator for "A Present For All".

Produces:
  1. proofs/demo_full_workflow.webm & proofs/demo_full_workflow.mp4 (1280x800 H.264)
     Complete human-paced multi-user journey (Alice -> Bob -> Carol -> Alice)
     with a dedicated full-width bottom narration bar and elevated toast lane
     (zero caption/toast collision in any frame).
  2. proofs/video_story_keyframes.png
     3x3 annotated storyboard contact sheet of key moments from the full workflow.
  3. proofs/demo_mobile_responsive.webm & proofs/demo_mobile_responsive.mp4 (390x844 H.264)
     Smooth mobile responsive walkthrough across Sign-In, My Wishlist, URL Auto-Fill,
     Group Wishlists, and Presents I'm Buying with zero horizontal overflow.

Run directly:
  python3 tests/e2e/record_demo_videos.py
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
                        padding-bottom: 48px !important;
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


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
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
    """Compose a crisp 3x3 editorial storyboard contact sheet from recorded keyframes."""
    cols = 3
    rows = (len(frames) + cols - 1) // cols
    thumb_w, thumb_h = 560, 350
    pad = 24
    header_h = 84
    caption_h = 40
    cell_h = thumb_h + caption_h

    canvas_w = pad + cols * (thumb_w + pad)
    canvas_h = header_h + pad + rows * (cell_h + pad)
    sheet = Image.new("RGB", (canvas_w, canvas_h), "#FAF7F2")
    draw = ImageDraw.Draw(sheet)

    font_title = _load_font(28, bold=True)
    font_sub = _load_font(15, bold=False)
    font_cap = _load_font(14, bold=True)

    draw.rectangle([0, 0, canvas_w, header_h], fill="#1E1B18")
    draw.text((pad, 16), "A Present For All — End-to-End Multi-User Video Storyboard", fill="#FAF7F2", font=font_title)
    draw.text(
        (pad, 52),
        "Real Rust server · Google OAuth2 + PKCE · URL Auto-Fill · Anti-Double-Buying · Strict Recipient Blindness",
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
        draw.text((x + 12, y + thumb_h + 11), label, fill="#1E1B18", font=font_cap)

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


def record_desktop_full_workflow(
    browser,
    rust_server: RustAppServer,
    store_server: MockStoreServer,
    raw_video_dir: Path,
    keyframes_dir: Path,
) -> tuple[Path, list[tuple[str, Path]]]:
    """Record seamless 1280x800 HD video of the complete Alice -> Bob -> Carol -> Alice story."""
    keyframes: list[tuple[str, Path]] = []

    def snap_keyframe(slug: str, label: str, page: Page) -> None:
        # Clear transient toasts before capturing clean storyboard tile
        page.evaluate("() => document.getElementById('toast-container')?.replaceChildren()")
        page.wait_for_timeout(100)
        out = keyframes_dir / f"{slug}.png"
        page.screenshot(path=str(out))
        keyframes.append((label, out))

    ctx = create_context(browser, {"width": 1280, "height": 800}, record_video_dir=raw_video_dir)
    page = ctx.new_page()
    tracker = PageErrorTracker(page, "video-desktop")

    # Step 1: Landing page
    page.goto(rust_server.base_url, wait_until="networkidle")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    set_video_caption(page, "1 / 9 · Landing", "Warm editorial landing page — Google OAuth2 sign-in ready")
    page.wait_for_timeout(1300)
    snap_keyframe("01_landing", "1. Editorial Landing & Google Sign-In", page)

    # Step 2: Google OAuth2 + PKCE Chooser -> Alice
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-alice"]', state="visible", timeout=10000)
    set_video_caption(page, "2 / 9 · OAuth2 + PKCE", "Alice Rivera signs in via Google OAuth 2.0 Authorization Code + PKCE (S256)")
    page.wait_for_timeout(1100)
    snap_keyframe("02_oauth", "2. Google OAuth2 + PKCE Account Chooser", page)

    page.click('[data-testid="oauth-user-alice"]')
    page.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
    set_video_caption(page, "3 / 9 · Create Circle", "Alice creates 'Winter Holiday Circle' and receives a shareable invite code")
    page.wait_for_timeout(900)

    # Step 3: Create Group
    page.click("#btn-empty-create-group")
    page.wait_for_selector("#modal-create-group[open]", state="visible", timeout=10000)
    page.fill("#input-group-name", "Winter Holiday Circle")
    page.fill("#input-group-desc", "Annual family & friends holiday gift exchange")
    page.wait_for_timeout(700)
    page.click("#btn-submit-group")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    invite_code = page.locator("#group-invite-code").text_content().strip()
    set_video_caption(page, "3 / 9 · Invite Code", f"Circle ready! Invite code {invite_code} copied for Bob & Carol")
    page.click("#btn-copy-invite")
    page.wait_for_timeout(900)

    # Step 4: URL Auto-Extraction for Present #1 & #2
    _scroll_element_near_top(page, "#surprise-shield-banner", offset_px=80)
    set_video_caption(page, "4 / 9 · URL Auto-Fill", "Alice pastes a store link — title, description & photo auto-populate from HTML")
    page.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
    page.wait_for_timeout(500)
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-name')?.value?.includes('Ceramic Pour-Over')""",
        timeout=10000,
    )
    page.wait_for_function(
        """() => {
            const img = document.querySelector('#preview-present-image-box img');
            return img && img.complete && img.naturalWidth > 0;
        }""",
        timeout=10000,
    )
    page.wait_for_timeout(1000)
    snap_keyframe("03_url_autofill", "3. Surprise Shield + URL Auto-Fill Preview", page)

    page.click("#btn-add-present")
    page.locator('#my-wishlist-grid .present-card__title:has-text("Handcrafted Ceramic Pour-Over Coffee Set")').wait_for(
        state="visible", timeout=10000
    )

    # Add Present #2 via URL auto-fill
    page.fill("#input-present-url", store_server.product_url("merino-throw-blanket"))
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-name')?.value?.includes('Merino Wool')""",
        timeout=10000,
    )
    page.wait_for_timeout(500)
    page.click("#btn-add-present")
    page.locator('#my-wishlist-grid .present-card__title:has-text("Woven Merino Wool Throw Blanket")').wait_for(
        state="visible", timeout=10000
    )
    _scroll_element_near_top(page, "#panel-my-wishlist .section-head", offset_px=88)
    set_video_caption(page, "4 / 9 · Alice's Wishlist", "Alice added 2 wishes — Surprise Shield protects every gift from spoilers")
    page.wait_for_timeout(1100)
    snap_keyframe("04_alice_wishlist", "4. Alice's Wishlist Cards (Surprise Shield)", page)

    # Step 5: Sign out Alice -> Sign in Bob Chen -> Join group -> Add wish -> Claim Alice's Present #1
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
    set_video_caption(page, "5 / 9 · Bob Signs In", "Bob Chen signs in with Google and joins Winter Holiday Circle")
    page.wait_for_timeout(800)
    page.click('[data-testid="oauth-user-bob"]')
    page.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)

    page.click("#btn-empty-join-group")
    page.fill("#input-invite-code", invite_code)
    page.wait_for_timeout(500)
    page.click("#btn-submit-join")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    # Bob adds a wish via JSON-LD
    page.fill("#input-present-url", store_server.product_url("mechanical-keyboard"))
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-name')?.value?.includes('Walnut Mechanical Keyboard')""",
        timeout=10000,
    )
    page.click("#btn-add-present")
    page.locator('#my-wishlist-grid .present-card__title:has-text("Walnut Mechanical Keyboard")').wait_for(
        state="visible", timeout=10000
    )

    # Bob switches to Group Wishlists and claims Alice's Ceramic Pour-Over
    page.click("#tab-others-wishlists")
    page.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
    _scroll_element_near_top(page, ".recipient-section", offset_px=88)
    set_video_caption(page, "6 / 9 · Bob Claims Gift", "Bob browses Group Wishlists and claims Alice's Ceramic Pour-Over")
    page.wait_for_timeout(800)
    pour_over_card = page.locator('.present-card:has-text("Handcrafted Ceramic Pour-Over Coffee Set")')
    pour_over_card.locator('[data-action="claim"]').click()
    pour_over_card.locator('.status-badge:has-text("You\'re buying this")').wait_for(
        state="visible", timeout=10000
    )
    _scroll_element_near_top(page, ".recipient-section", offset_px=88)
    page.wait_for_timeout(900)
    snap_keyframe("05_bob_claims", "5. Bob Claims Alice's Gift #1", page)

    # Bob visits Presents I'm Buying and marks it Purchased
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#tab-my-buying")
    page.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
    set_video_caption(page, "6 / 9 · Buying Checklist", "Bob tracks his private shopping list and marks the gift as Purchased ✓")
    page.wait_for_timeout(700)
    page.locator('#my-buying-list [data-action="toggle-purchase"]').first.click()
    page.locator('#my-buying-list [data-action="toggle-purchase"][aria-pressed="true"]').first.wait_for(
        state="visible", timeout=10000
    )
    page.wait_for_timeout(1000)
    snap_keyframe("06_bob_purchased", "6. Bob's Shopping List (Purchased ✓)", page)

    # Step 7: Sign out Bob -> Sign in Carol Patel -> Join -> Sees Claimed by Bob Chen -> Claims #2
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-carol"]', state="visible", timeout=10000)
    set_video_caption(page, "7 / 9 · Carol Joins Circle", "Carol Patel signs in and joins to coordinate without duplicate gifts")
    page.wait_for_timeout(800)
    page.click('[data-testid="oauth-user-carol"]')
    page.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)

    page.click("#btn-empty-join-group")
    page.fill("#input-invite-code", invite_code)
    page.click("#btn-submit-join")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    page.click("#tab-others-wishlists")
    page.wait_for_selector('.status-badge:has-text("Claimed by Bob Chen")', state="visible", timeout=10000)
    _scroll_element_near_top(page, ".recipient-section", offset_px=88)
    set_video_caption(
        page,
        "7 / 9 · Zero Duplicates",
        "Carol sees 'Claimed by Bob Chen' (locked) — preventing double-buying — and claims Gift #2",
    )
    page.wait_for_timeout(1100)
    snap_keyframe("07_carol_anti_dup", "7. Carol Sees 'Claimed by Bob Chen' (Locked)", page)

    merino_card = page.locator('.present-card:has-text("Woven Merino Wool Throw Blanket")')
    merino_card.locator('[data-action="claim"]').click()
    merino_card.locator('.status-badge:has-text("You\'re buying this")').wait_for(
        state="visible", timeout=10000
    )
    _scroll_element_near_top(page, ".recipient-section", offset_px=88)
    page.wait_for_timeout(1000)
    snap_keyframe("08_carol_claims_2", "8. Carol Claims Gift #2 (Coordinated)", page)

    # Step 8: Return to Alice -> Show Surprise Shield + Alice's Wishlist Cards (ZERO Leaks!)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.click("#btn-logout")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-alice"]', state="visible", timeout=10000)
    page.click('[data-testid="oauth-user-alice"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    page.click("#tab-my-wishlist")
    page.wait_for_selector("#my-wishlist-grid .present-card", state="visible", timeout=10000)
    set_video_caption(
        page,
        "9 / 9 · Surprise Shield Proof",
        "Alice returns to My Wishlist — Surprise Shield active: ZERO buyer, claim, or purchase status!",
    )
    page.wait_for_timeout(900)
    _scroll_element_near_top(page, "#panel-my-wishlist .section-head", offset_px=88)
    page.wait_for_timeout(1300)
    snap_keyframe("09_alice_blind_proof", "9. Alice's Cards: ZERO Buyer/Claim Spoilers", page)

    tracker.assert_clean()
    video_path = Path(page.video.path())
    ctx.close()
    return video_path, keyframes


def record_mobile_responsive_video(
    browser,
    rust_server: RustAppServer,
    store_server: MockStoreServer,
    raw_video_dir: Path,
) -> Path:
    """Record a crisp 390x844 mobile viewport walkthrough proving responsive UX with 0 overflow."""
    ctx = create_context(browser, {"width": 390, "height": 844}, record_video_dir=raw_video_dir)
    page = ctx.new_page()
    tracker = PageErrorTracker(page, "video-mobile")

    # Mobile Landing
    page.goto(rust_server.base_url, wait_until="networkidle")
    page.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-video-landing")
    set_video_caption(page, "Mobile 390px", "Responsive landing · zero overflow")
    page.wait_for_timeout(1200)

    # Mobile Google OAuth2 Sign-in as Bob
    page.click("#btn-google-signin")
    page.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
    page.wait_for_timeout(800)
    page.click('[data-testid="oauth-user-bob"]')
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-video-my-wishlist")
    set_video_caption(page, "My Wishlist", "URL auto-fill & 44px+ touch targets")
    page.wait_for_timeout(900)

    # Mobile URL auto-fill preview
    page.fill("#input-present-url", store_server.product_url("botanical-print-book"))
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """() => document.getElementById('input-present-name')?.value?.includes('Pressed Botanicals')""",
        timeout=10000,
    )
    page.wait_for_timeout(900)
    page.click("#btn-reset-present-form")

    # Mobile Group Wishlists
    page.click("#tab-others-wishlists")
    page.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-video-group-wishlists")
    set_video_caption(page, "Group Wishlists", "Clear status badges on mobile cards")
    page.wait_for_timeout(900)
    _scroll_element_near_top(page, ".recipient-section", offset_px=16)
    page.wait_for_timeout(1100)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'instant' })")
    page.wait_for_timeout(400)

    # Mobile Presents I'm Buying
    page.click("#tab-my-buying")
    page.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
    assert_no_horizontal_overflow(page, "mobile-video-my-buying")
    _scroll_element_near_top(page, "#my-buying-summary", offset_px=16)
    set_video_caption(page, "Presents I'm Buying", "Stacked actions · 0px overflow")
    page.wait_for_timeout(1300)

    tracker.assert_clean()
    video_path = Path(page.video.path())
    ctx.close()
    return video_path


def main() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    tmp_dir = tempfile.TemporaryDirectory(prefix="apresentforall-video-")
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

            print("[1/2] Recording HD Desktop Full Workflow Video (1280x800)...", flush=True)
            desktop_webm_raw, keyframes = record_desktop_full_workflow(
                browser, rust_server, store_server, raw_desktop_dir, keyframes_dir
            )
            desktop_webm_out = PROOFS_DIR / "demo_full_workflow.webm"
            desktop_mp4_out = PROOFS_DIR / "demo_full_workflow.mp4"
            shutil.copy2(desktop_webm_raw, desktop_webm_out)
            convert_webm_to_mp4(desktop_webm_out, desktop_mp4_out)

            storyboard_out = PROOFS_DIR / "video_story_keyframes.png"
            build_keyframe_contact_sheet(keyframes, storyboard_out)
            print(f"  -> Saved {desktop_webm_out}", flush=True)
            print(f"  -> Saved {desktop_mp4_out}", flush=True)
            print(f"  -> Saved {storyboard_out}", flush=True)

            print("[2/2] Recording HD Mobile Responsive Video (390x844)...", flush=True)
            mobile_webm_raw = record_mobile_responsive_video(
                browser, rust_server, store_server, raw_mobile_dir
            )
            mobile_webm_out = PROOFS_DIR / "demo_mobile_responsive.webm"
            mobile_mp4_out = PROOFS_DIR / "demo_mobile_responsive.mp4"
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

    print("\nALL DEMO VIDEOS & STORYBOARD GENERATED SUCCESSFULLY!", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
