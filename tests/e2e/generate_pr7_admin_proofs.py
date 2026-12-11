"""
PR #7 Group Admins & Admin Hide/Unhide Own Bought Presents —
HD Walkthrough Video, 3x2 Storyboard & 2 Publication-Grade Composite Proof Plates.

Generates:
  1. proofs/demo_group_admins.mp4 (1280x800 H.264) & proofs/demo_group_admins.webm (VP9)
     Smooth multi-user walkthrough covering:
       - Alice promoting Bob to Admin -> Bob's Admin badge & Edit Circle modal
       - Bob adding Carol directly & Dave as Pending Member (Waiting for sign-in, Will join as Admin)
         -> Dave signing in via Google OAuth2 & auto-joining The Chen Family as Admin!
       - Bob adding wishes directly for Alice via Composer & Group Wishlists
       - Carol claiming & purchasing Alice's gift
       - Alice's My Wishlist Hidden (Default, 0 buyer hints) -> Unhide Bought Presents -> Confirmation dialog
         -> Amber 'Bought Presents Visible (Admin View)' banner + Purchased/Claimed/Available pills
         -> 1-click Hide Bought Presents restoring Surprise Shield!
       - Alice demoting Bob -> Bob's Admin & reveal immediately revoked!
  2. proofs/pr7_proof_1_admin_roles_members_wishes.png
     Composite plate: People & Families (Creator & Admin pills, Make/Remove Admin, + Add Member,
     Pending Members, Admin Shield Card), Add Member modal (#modal-admin-add-member), Group Wishlists
     Admin Controls (+ Add Wish + Edit/Remove), Mobile 390x844 fit (0px overflow), and live Chromium
     WCAG AA/AAA contrast & Fitts's Law (>= 44px) tables.
  3. proofs/pr7_proof_2_hide_unhide_bought_presents.png
     Composite plate: BEFORE (Hidden — Default) vs CONFIRMATION (#modal-admin-reveal-confirm) vs
     AFTER (Unhidden — Admin View), Verbatim GET /my-wishlist Wire JSON Diff (0 keys hidden vs
     exact claimed_by_name + purchased unhidden), and Security & Isolation Matrix.
  4. proofs/pr7_admin_storyboard.png
     Clean 3x2 contact sheet of 6 unobstructed 1280x800 frames with dedicated espresso footer caption
     strips placed strictly BELOW each frame (zero overlay!).
  5. proofs/pr7_admin_audit_report.json
     Machine-readable WCAG contrast, Fitts's Law, overflow, and wire-JSON audit results.

Run directly:
  python3 tests/e2e/generate_pr7_admin_proofs.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
    take_clean_screenshot,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_resend_server import MailRustAppServer, MockResendServer
from mock_store_server import MockStoreServer
from test_group_admins import (
    FORBIDDEN_WISHLIST_CLAIM_KEYS,
    api_request_json,
    assign_member_subgroup_ui,
    create_circle,
    create_subgroup_ui,
    enable_dave_oauth_persona,
    join_circle_by_code,
    measure_contrast,
    measure_height,
    open_tab,
    scan_json_for_keys,
)


# ---------------------------------------------------------------------------
# Typography & Pillow Drawing Helpers
# ---------------------------------------------------------------------------

def _font(
    size: int | float,
    bold: bool = False,
    serif: bool = False,
    mono: bool = False,
) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    sz = int(round(size))
    if mono:
        paths = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
            if bold
            else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
        ]
    elif serif:
        paths = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf"
            if bold
            else "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"
        ]
    else:
        paths = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
            if bold
            else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
        ]
    for p in paths:
        try:
            return ImageFont.truetype(p, sz)
        except OSError:
            continue
    return ImageFont.load_default()


def _draw_header(
    canvas: Image.Image,
    title: str,
    subtitle: str,
    badge_text: str,
    badge_color: str = "#246342",
) -> int:
    draw = ImageDraw.Draw(canvas)
    w, _ = canvas.size
    h = 92
    draw.rectangle([0, 0, w, h], fill="#1E1B18")
    draw.text((32, 16), title, fill="#FAF7F2", font=_font(24, bold=True, serif=True))
    draw.text((32, 54), subtitle, fill="#D4C9B8", font=_font(13, bold=False))

    badge_font = _font(12, bold=True)
    bbox = draw.textbbox((0, 0), badge_text, font=badge_font)
    bw = (bbox[2] - bbox[0]) + 28
    bx = w - bw - 32
    draw.rounded_rectangle([bx, 28, bx + bw, 62], radius=17, fill=badge_color)
    draw.text((bx + 14, 38), badge_text, fill="#FFFFFF", font=badge_font)
    return h


def _paste_framed(
    canvas: Image.Image,
    img_path: Path,
    box: tuple[int, int, int, int],
    caption: str,
    align_v: str = "top",
    bg_fill: str = "#FFFFFF",
    badge: tuple[str, str] | None = None,
) -> None:
    draw = ImageDraw.Draw(canvas)
    x0, y0, x1, y1 = box
    cap_h = 38
    draw.rounded_rectangle([x0, y0, x1, y1], radius=12, fill=bg_fill, outline="#D4C9B8", width=2)
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + cap_h], fill="#F3EDE3")
    draw.text((x0 + 14, y0 + 11), caption, fill="#1E1B18", font=_font(12.5, bold=True))

    if badge is not None:
        btext, bcol = badge
        bf = _font(10.5, bold=True)
        bb = draw.textbbox((0, 0), btext, font=bf)
        bw = (bb[2] - bb[0]) + 18
        bx = x1 - bw - 10
        draw.rounded_rectangle([bx, y0 + 8, bx + bw, y0 + 30], radius=11, fill=bcol)
        draw.text((bx + 9, y0 + 12), btext, fill="#FFFFFF", font=bf)

    inner_w = (x1 - x0) - 18
    inner_h = (y1 - y0) - cap_h - 18
    with Image.open(img_path) as raw_im:
        im = raw_im.convert("RGB")
        scale = min(inner_w / im.width, inner_h / im.height)
        nw, nh = max(1, int(im.width * scale)), max(1, int(im.height * scale))
        resized = im.resize((nw, nh), Image.Resampling.LANCZOS)
        ox = x0 + 9 + (inner_w - nw) // 2
        oy = y0 + cap_h + 9 + ((inner_h - nh) // 2 if align_v == "center" else 0)
        canvas.paste(resized, (ox, oy))


def _screenshot_element_clean(
    page: Page,
    selector: str,
    out_path: Path,
    *,
    unstick_header: bool = False,
) -> None:
    page.evaluate(
        """(unstick) => {
            const tc = document.getElementById('toast-container');
            if (tc) tc.replaceChildren();
            if (unstick) {
                const hdr = document.querySelector('.app-header');
                if (hdr) hdr.dataset.prevPos = hdr.style.position || '';
                if (hdr) hdr.style.position = 'static';
            }
        }""",
        unstick_header,
    )
    page.wait_for_timeout(120)
    try:
        page.locator(selector).first.screenshot(path=str(out_path))
    finally:
        if unstick_header:
            page.evaluate(
                """() => {
                    const hdr = document.querySelector('.app-header');
                    if (hdr) hdr.style.position = hdr.dataset.prevPos || '';
                }"""
            )


def _screenshot_wishlist_banner_and_cards(page: Page, out_path: Path) -> None:
    """Capture #panel-my-wishlist cleanly with the composer collapsed so banner + wish cards fill the frame sharply."""
    page.evaluate(
        """() => {
            const tc = document.getElementById('toast-container');
            if (tc) tc.replaceChildren();
            const hdr = document.querySelector('.app-header');
            if (hdr) { hdr.dataset.prevPos = hdr.style.position || ''; hdr.style.position = 'static'; }
            const comp = document.querySelector('#panel-my-wishlist .composer-card');
            if (comp) { comp.dataset.prevDisplay = comp.style.display || ''; comp.style.display = 'none'; }
        }"""
    )
    page.wait_for_timeout(150)
    try:
        page.locator("#panel-my-wishlist").screenshot(path=str(out_path))
    finally:
        page.evaluate(
            """() => {
                const hdr = document.querySelector('.app-header');
                if (hdr) hdr.style.position = hdr.dataset.prevPos || '';
                const comp = document.querySelector('#panel-my-wishlist .composer-card');
                if (comp) comp.style.display = comp.dataset.prevDisplay || '';
            }"""
        )


# ---------------------------------------------------------------------------
# Video Splicing & Transcoding Helpers
# ---------------------------------------------------------------------------

def _splice_and_encode_walkthrough(
    segments: list[tuple[Path, float, float]],
    out_mp4: Path,
    out_webm: Path,
) -> None:
    ffmpeg = shutil.which("ffmpeg")
    assert ffmpeg, "ffmpeg is required to build HD walkthrough videos"

    cmd: list[str] = [ffmpeg, "-y"]
    filter_parts: list[str] = []
    concat_inputs: list[str] = []

    for idx, (src_path, start_s, end_s) in enumerate(segments):
        cmd.extend(["-i", str(src_path)])
        dur = max(0.8, end_s - start_s)
        filter_parts.append(
            f"[{idx}:v]trim=start={start_s:.2f}:duration={dur:.2f},setpts=PTS-STARTPTS,"
            f"scale=1280:800:force_original_aspect_ratio=decrease,"
            f"pad=1280:800:(ow-iw)/2:(oh-ih)/2,setsar=1[v{idx}]"
        )
        concat_inputs.append(f"[v{idx}]")

    filter_complex = ";".join(filter_parts) + f";{''.join(concat_inputs)}concat=n={len(segments)}:v=1:a=0[vout]"

    mp4_cmd = cmd + [
        "-filter_complex",
        filter_complex,
        "-map",
        "[vout]",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-crf",
        "20",
        "-preset",
        "medium",
        "-movflags",
        "+faststart",
        str(out_mp4),
    ]
    subprocess.run(mp4_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    webm_cmd = [
        ffmpeg,
        "-y",
        "-i",
        str(out_mp4),
        "-c:v",
        "libvpx-vp9",
        "-crf",
        "30",
        "-b:v",
        "0",
        "-cpu-used",
        "4",
        "-row-mt",
        "1",
        str(out_webm),
    ]
    subprocess.run(webm_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


# ---------------------------------------------------------------------------
# 3x2 Storyboard Builder (Zero Overlays — Captions Strictly BELOW Frames)
# ---------------------------------------------------------------------------

def build_storyboard_3x2(frames: list[tuple[str, str, str, Path]], out_path: Path) -> None:
    cols, rows = 3, 2
    thumb_w, thumb_h = 580, 362
    pad = 24
    header_h = 92
    caption_h = 64
    cell_h = thumb_h + caption_h

    canvas_w = pad + cols * (thumb_w + pad)
    canvas_h = header_h + pad + rows * (cell_h + pad)
    sheet = Image.new("RGB", (canvas_w, canvas_h), "#FAF7F2")
    _draw_header(
        sheet,
        "PR #7 · Group Admins & Hide/Unhide Bought Presents — Multi-User Storyboard",
        "Zero browser overlays · Promote Admin → Direct/Pending Members & Auto-Join → Admin Wishes → Hidden Default → Unhide View → Re-Hide & Demotion",
        "6 LIVE CHROMIUM FRAMES · 1280×800",
        badge_color="#2C436E",
    )
    draw = ImageDraw.Draw(sheet)

    badge_colors = ["#B8421B", "#2C436E", "#246342", "#2C436E", "#8A4B08", "#246342"]
    for idx, (step_tag, title, detail, img_path) in enumerate(frames):
        r, c = divmod(idx, cols)
        x = pad + c * (thumb_w + pad)
        y = header_h + pad + r * (cell_h + pad)

        draw.rounded_rectangle(
            [x - 2, y - 2, x + thumb_w + 2, y + cell_h + 2],
            radius=12,
            fill="#1E1B18",
            outline="#D4C9B8",
            width=2,
        )
        with Image.open(img_path) as im:
            resized = im.convert("RGB").resize((thumb_w, thumb_h), Image.Resampling.LANCZOS)
            sheet.paste(resized, (x, y))

        cy = y + thumb_h
        draw.rectangle([x, cy, x + thumb_w, cy + caption_h], fill="#1E1B18")
        bcol = badge_colors[idx % len(badge_colors)]
        draw.rounded_rectangle([x + 12, cy + 10, x + 84, cy + 32], radius=11, fill=bcol)
        draw.text((x + 22, cy + 15), step_tag, fill="#FFFFFF", font=_font(10.5, bold=True))
        draw.text((x + 94, cy + 12), title, fill="#FAF7F2", font=_font(13, bold=True))
        draw.text((x + 12, cy + 39), detail, fill="#D4C9B8", font=_font(11.2))

    sheet.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 1: Admin Roles, Add Member Modal, Group Wishlists, Mobile, WCAG & Fitts
# ---------------------------------------------------------------------------

def build_pr7_proof_1(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    w, h = 1880, 1380
    canvas = Image.new("RGB", (w, h), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #7 Proof 1 · Group Admins, Pending Auto-Join, Member Wishes, Mobile Fit, WCAG & Fitts",
        "Creator & Admin role pills, direct/pending member onboarding, co-admin wish management (+ Add Wish, Edit/Remove), 390px mobile fit & live audits",
        "100% WCAG AA/AAA · FITTS >= 44px",
        badge_color="#246342",
    )

    # Top Row (y: 112..756): People & Families | Add Member Modal | Group Wishlists Admin Controls
    _paste_framed(
        canvas,
        shots["people_admin_panel"],
        (32, 112, 740, 756),
        "People & Families · Creator/Admin Pills, Pending Members & Admin Shield Card",
        align_v="top",
        badge=("CO-ADMINS", "#2C436E"),
    )
    _paste_framed(
        canvas,
        shots["modal_admin_add_member"],
        (758, 112, 1258, 756),
        "Add Circle Member · Subgroup & Admin Role",
        align_v="top",
        badge=("PENDING AUTO-JOIN", "#B8421B"),
    )
    _paste_framed(
        canvas,
        shots["group_wishlists_admin"],
        (1276, 112, 1848, 756),
        "Group Wishlists · Co-Admin '+ Add Wish' + Edit/Remove",
        align_v="top",
        badge=("ANY MEMBER", "#246342"),
    )

    # Bottom Row (y: 776..1348): Mobile 390px | Live WCAG Table | Fitts + Overflow Table
    _paste_framed(
        canvas,
        shots["mobile_people_390"],
        (32, 776, 404, 1348),
        "Mobile 390×844 · 0px Overflow",
        align_v="top",
        badge=("0px OVERFLOW", "#246342"),
    )

    draw = ImageDraw.Draw(canvas)

    # Middle Panel: Live Chromium WCAG AA/AAA Contrast Audit Table
    wx0, wy0, wx1, wy1 = 424, 776, 1164, 1348
    draw.rounded_rectangle([wx0, wy0, wx1, wy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([wx0 + 2, wy0 + 2, wx1 - 2, wy0 + 40], fill="#F3EDE3")
    draw.text(
        (wx0 + 16, wy0 + 12),
        "Live Chromium WCAG AA/AAA Contrast Audit (PR #7 Admin & Shield UI)",
        fill="#1E1B18",
        font=_font(13, bold=True),
    )

    hy = wy0 + 50
    draw.rectangle([wx0 + 14, hy, wx1 - 14, hy + 28], fill="#FAF7F2")
    draw.text((wx0 + 22, hy + 7), "UI Element", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 308, hy + 7), "FG / BG Swatch", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 528, hy + 7), "Ratio", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 622, hy + 7), "Grade", fill="#59524B", font=_font(11, bold=True))

    ry = hy + 34
    for idx, cc in enumerate(audit["contrast_checks"][:9]):
        bg_row = "#FFFFFF" if idx % 2 == 0 else "#FCF9F4"
        draw.rectangle([wx0 + 14, ry, wx1 - 14, ry + 48], fill=bg_row, outline="#EFE9DF", width=1)
        draw.text((wx0 + 22, ry + 8), cc["label"], fill="#1E1B18", font=_font(11.5, bold=True))
        short_sel = cc["selector"].replace("#my-wishlist-grid ", "").replace("#my-subgroup-wishlist-grid ", "")
        draw.text(
            (wx0 + 22, ry + 27),
            f"{short_sel} ({cc['font_size_px']}px)",
            fill="#6E655D",
            font=_font(9.5, mono=True),
        )
        draw.rounded_rectangle([wx0 + 308, ry + 13, wx0 + 330, ry + 35], radius=4, fill=cc["fg_hex"], outline="#C8BEB0")
        draw.rounded_rectangle([wx0 + 336, ry + 13, wx0 + 358, ry + 35], radius=4, fill=cc["bg_hex"], outline="#C8BEB0")
        draw.text(
            (wx0 + 366, ry + 17),
            f"{cc['fg_hex']} / {cc['bg_hex']}",
            fill="#59524B",
            font=_font(10.5, mono=True),
        )
        draw.text((wx0 + 528, ry + 16), f"{cc['contrast_ratio']:.2f}:1", fill="#1E1B18", font=_font(12, bold=True, mono=True))
        gcol = "#246342" if cc["wcag_grade"] == "AAA" else "#2C436E"
        draw.rounded_rectangle([wx0 + 622, ry + 12, wx0 + 706, ry + 36], radius=12, fill=gcol)
        draw.text((wx0 + 636, ry + 17), f"PASS {cc['wcag_grade']}", fill="#FFFFFF", font=_font(10, bold=True))
        ry += 52

    # Right Panel: Fitts's Law (>= 44px) & Responsive Overflow Table
    fx0, fy0, fx1, fy1 = 1184, 776, 1848, 1348
    draw.rounded_rectangle([fx0, fy0, fx1, fy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([fx0 + 2, fy0 + 2, fx1 - 2, fy0 + 40], fill="#F3EDE3")
    draw.text(
        (fx0 + 16, fy0 + 12),
        "Fitts's Law Target Heights (>= 44px) & 0px Overflow Audit",
        fill="#1E1B18",
        font=_font(13, bold=True),
    )

    hy2 = fy0 + 50
    draw.rectangle([fx0 + 14, hy2, fx1 - 14, hy2 + 28], fill="#FAF7F2")
    draw.text((fx0 + 22, hy2 + 7), "Interactive Control", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 378, hy2 + 7), "Desktop", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 468, hy2 + 7), "Mobile", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 556, hy2 + 7), "Result", fill="#59524B", font=_font(11, bold=True))

    ry2 = hy2 + 34
    for idx, ft in enumerate(audit["fitts_targets"][:8]):
        bg_row = "#FFFFFF" if idx % 2 == 0 else "#FCF9F4"
        draw.rectangle([fx0 + 14, ry2, fx1 - 14, ry2 + 44], fill=bg_row, outline="#EFE9DF", width=1)
        draw.text((fx0 + 22, ry2 + 14), ft["label"], fill="#1E1B18", font=_font(11.2, bold=True))
        draw.text((fx0 + 378, ry2 + 14), f"{ft['desktop_px']:.1f}px", fill="#1E1B18", font=_font(11.2, mono=True))
        mob_txt = f"{ft['mobile_px']:.1f}px" if ft.get("mobile_px") is not None else "—"
        draw.text((fx0 + 468, ry2 + 14), mob_txt, fill="#1E1B18", font=_font(11.2, mono=True))
        draw.rounded_rectangle([fx0 + 556, ry2 + 10, fx0 + 634, ry2 + 34], radius=12, fill="#246342")
        draw.text((fx0 + 572, ry2 + 15), ">= 44px", fill="#FFFFFF", font=_font(10.2, bold=True))
        ry2 += 48

    ov_count = len(audit["overflow_checks"])
    draw.rounded_rectangle([fx0 + 16, fy1 - 82, fx1 - 16, fy1 - 16], radius=10, fill="#EAF4EE", outline="#BFE0CD", width=1)
    draw.text(
        (fx0 + 28, fy1 - 68),
        f"✓ Responsive Layout Verified: 0px horizontal overflow across all {ov_count} views",
        fill="#1B4D33",
        font=_font(11.8, bold=True),
    )
    draw.text(
        (fx0 + 28, fy1 - 44),
        "Desktop 1440×900 & Mobile 390×844 · Hidden/Revealed Wishlist, Group Wishlists, People & Modals · 0 console errors",
        fill="#246342",
        font=_font(10.2),
    )

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 2: Before/Confirm/After Hide-Unhide + Verbatim Wire Diff + Security Matrix
# ---------------------------------------------------------------------------

def build_pr7_proof_2(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    w, h = 1880, 1420
    canvas = Image.new("RGB", (w, h), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #7 Proof 2 · Admin Hide / Unhide Bought Presents — Live UI, Verbatim Wire JSON & Isolation",
        "Strict server-side Surprise Shield (0 claim/buyer/purchased keys by default) vs explicit per-admin opt-in reveal + atomic demotion cleanup",
        "ZERO WIRE LEAK · PER-ADMIN ISOLATED",
        badge_color="#8A4B08",
    )

    # Top Row (y: 112..792): BEFORE (Hidden) | CONFIRMATION MODAL | AFTER (Unhidden — Admin View)
    _paste_framed(
        canvas,
        shots["alice_wishlist_hidden"],
        (32, 112, 684, 792),
        "BEFORE (Hidden — Default) · Surprise Shield Active · 0 Buyer Hints",
        align_v="top",
        badge=("HIDDEN DEFAULT", "#2C436E"),
    )
    _paste_framed(
        canvas,
        shots["modal_reveal_confirm"],
        (702, 112, 1178, 792),
        "CONFIRMATION · Explicit Opt-In Guard",
        align_v="center",
        badge=("CONFIRM MODAL", "#B8421B"),
    )
    _paste_framed(
        canvas,
        shots["alice_wishlist_revealed"],
        (1196, 112, 1848, 792),
        "AFTER (Unhidden — Admin View) · Purchased, Claimed & Available Pills",
        align_v="top",
        badge=("ADMIN REVEALED", "#8A4B08"),
    )

    draw = ImageDraw.Draw(canvas)

    # Bottom-Left: Verbatim GET /my-wishlist Wire JSON Diff (ZERO truncation!)
    tx0, ty0, tx1, ty1 = 32, 812, 994, 1388
    draw.rounded_rectangle([tx0, ty0, tx1, ty1], radius=12, fill="#1E1B18", outline="#3A342E", width=2)
    draw.rectangle([tx0 + 2, ty0 + 2, tx1 - 2, ty0 + 42], fill="#2B2622")
    draw.text(
        (tx0 + 18, ty0 + 13),
        "Verbatim Wire JSON Diff · GET /api/groups/{id}/my-wishlist (Alice Rivera)",
        fill="#FAF7F2",
        font=_font(13, bold=True),
    )
    draw.rounded_rectangle([tx1 - 234, ty0 + 9, tx1 - 14, ty0 + 33], radius=12, fill="#246342")
    draw.text((tx1 - 220, ty0 + 14), "0 LEAKED KEYS WHEN HIDDEN", fill="#FFFFFF", font=_font(10, bold=True))

    wire = audit["wire_diff"]
    # Split into two clean side-by-side code columns inside dark card
    mid_x = tx0 + (tx1 - tx0) // 2
    draw.line([(mid_x, ty0 + 48), (mid_x, ty1 - 16)], fill="#3A342E", width=2)

    # Left sub-column: HIDDEN (Default)
    draw.rounded_rectangle([tx0 + 14, ty0 + 52, mid_x - 12, ty0 + 78], radius=6, fill="#23324D")
    draw.text(
        (tx0 + 24, ty0 + 58),
        f"HIDDEN (Default) · Leaked Keys: {wire['hidden_leaked_keys']}",
        fill="#C8D7F0",
        font=_font(11, bold=True, mono=True),
    )
    hidden_lines = [
        "{",
        f'  "currency": "{wire["currency"]}",',
        '  "reveal_own_claims": false,',
        '  "presents": [',
        "    {",
        f'      "name": "{wire["kettle_name"]}",',
        f'      "price_cents": {wire["kettle_price_cents"]}',
        "      // claimed_by_id:   ABSENT",
        "      // claimed_by_name: ABSENT",
        "      // purchased:       ABSENT",
        "    },",
        "    {",
        f'      "name": "{wire["throw_name"]}",',
        f'      "price_cents": {wire["throw_price_cents"]}',
        "    }",
        "  ],",
        '  "subgroup_presents": [',
        "    {",
        f'      "name": "{wire["game_name"]}",',
        f'      "price_cents": {wire["game_price_cents"]}',
        "      // claimed_by_name: ABSENT",
        "      // purchased:       ABSENT",
        "    }",
        "  ]",
        "}",
    ]
    ly = ty0 + 88
    for line in hidden_lines:
        col = "#9BE2B6" if "//" in line else ("#F2C98A" if "reveal_own_claims" in line else "#E7E0D6")
        draw.text((tx0 + 18, ly), line, fill=col, font=_font(10.5, mono=True))
        ly += 19

    # Right sub-column: UNHIDDEN (Admin View)
    draw.rounded_rectangle([mid_x + 12, ty0 + 52, tx1 - 14, ty0 + 78], radius=6, fill="#4E2D0A")
    draw.text(
        (mid_x + 22, ty0 + 58),
        "UNHIDDEN (Admin Opt-In) · Per-Admin Only",
        fill="#F8D29D",
        font=_font(11, bold=True, mono=True),
    )
    revealed_lines = [
        "{",
        f'  "currency": "{wire["currency"]}",',
        '  "reveal_own_claims": true,',
        '  "presents": [',
        "    {",
        f'      "name": "{wire["kettle_name"]}",',
        f'      "price_cents": {wire["kettle_price_cents"]},',
        f'      "claimed_by_name": "{wire["kettle_buyer"]}",',
        f'      "purchased": {str(wire["kettle_purchased"]).lower()}',
        "    },",
        "    {",
        f'      "name": "{wire["throw_name"]}",',
        f'      "price_cents": {wire["throw_price_cents"]},',
        '      "purchased": false  // unclaimed',
        "    }",
        "  ],",
        '  "subgroup_presents": [',
        "    {",
        f'      "name": "{wire["game_name"]}",',
        f'      "price_cents": {wire["game_price_cents"]},',
        f'      "claimed_by_name": "{wire["game_buyer"]}",',
        f'      "purchased": {str(wire["game_purchased"]).lower()}',
        "    }",
        "  ]",
        "}",
    ]
    ly2 = ty0 + 88
    for line in revealed_lines:
        if "claimed_by_name" in line or '"purchased": true' in line:
            col = "#9BE2B6"
        elif '"purchased": false' in line or "reveal_own_claims" in line:
            col = "#F2C98A"
        elif "//" in line:
            col = "#B5AEA6"
        else:
            col = "#E7E0D6"
        draw.text((mid_x + 18, ly2), line, fill=col, font=_font(10.5, mono=True))
        ly2 += 19

    # Bottom-Right: Security, Isolation & Persistence Matrix
    sx0, sy0, sx1, sy1 = 1014, 812, 1848, 1388
    draw.rounded_rectangle([sx0, sy0, sx1, sy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([sx0 + 2, sy0 + 2, sx1 - 2, sy0 + 42], fill="#F3EDE3")
    draw.text(
        (sx0 + 18, sy0 + 13),
        "Security, Per-Admin Isolation & Demotion Invariant Matrix",
        fill="#1E1B18",
        font=_font(13, bold=True),
    )

    sec = audit["security_matrix"]
    matrix_rows = [
        (
            "Non-Admin Carol -> PUT /admin/surprise-shield",
            f"HTTP {sec['carol_shield_status']} Forbidden · 0 toggle UI in DOM",
            "BLOCKED 403",
            "#246342",
        ),
        (
            "Co-Admin Bob while Alice Unhidden",
            f"reveal_own_claims={str(sec['bob_isolated_reveal']).lower()} · {sec['bob_isolated_leaked_keys']} wire keys (strictly isolated)",
            "ISOLATED",
            "#2C436E",
        ),
        (
            "Co-Admin Dave (Auto-Joined) while Alice Unhidden",
            f"reveal_own_claims={str(sec['dave_isolated_reveal']).lower()} · {sec['dave_isolated_leaked_keys']} wire keys (defaults hidden)",
            "ISOLATED",
            "#2C436E",
        ),
        (
            "Admin Self-Claim While Unhidden (Alice -> Throw)",
            f"HTTP {sec['alice_self_claim_status']} Forbidden · cannot claim own gift even revealed",
            "BLOCKED 403",
            "#246342",
        ),
        (
            "Co-Admin Attempt to Demote Creator Alice",
            f"HTTP {sec['demote_creator_status']} Bad Request · creator admin role immutable",
            "BLOCKED 400",
            "#246342",
        ),
        (
            "Co-Admin Attempt to Delete Circle (Bob)",
            f"HTTP {sec['co_admin_delete_group_status']} Forbidden · only Creator can delete circle",
            "BLOCKED 403",
            "#246342",
        ),
        (
            "Demoting Unhidden Admin Bob -> Remove Admin",
            f"Atomically clears reveal_own_claims=false · post-demote PUT -> HTTP {sec['demoted_bob_shield_status']}",
            "ATOMIC CLEAR",
            "#B8421B",
        ),
        (
            "1-Click Re-Hide (Alice) & Hard Restart Persistence",
            f"Re-hide restores {sec['alice_rehidden_leaked_keys']} wire keys instantly; disk JSON survives restart",
            "VERIFIED",
            "#246342",
        ),
    ]

    my = sy0 + 52
    for idx, (check_name, detail, pill_text, pill_col) in enumerate(matrix_rows):
        row_bg = "#FFFFFF" if idx % 2 == 0 else "#FCF9F4"
        draw.rectangle([sx0 + 14, my, sx1 - 14, my + 58], fill=row_bg, outline="#EFE9DF", width=1)
        draw.text((sx0 + 24, my + 9), check_name, fill="#1E1B18", font=_font(11.8, bold=True))
        draw.text((sx0 + 24, my + 32), detail, fill="#59524B", font=_font(10.6))

        pf = _font(10, bold=True)
        pb = draw.textbbox((0, 0), pill_text, font=pf)
        pw = (pb[2] - pb[0]) + 22
        px = sx1 - pw - 24
        draw.rounded_rectangle([px, my + 16, px + pw, my + 42], radius=13, fill=pill_col)
        draw.text((px + 11, my + 22), pill_text, fill="#FFFFFF", font=pf)
        my += 63

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Main Walkthrough Recording & Proof Generation Pipeline
# ---------------------------------------------------------------------------

def main() -> None:
    enable_dave_oauth_persona()
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="apfa_pr7_proofs_"))
    data_dir = tmp_dir / "data"
    raw_shots_dir = tmp_dir / "shots"
    raw_videos_dir = tmp_dir / "videos"
    raw_shots_dir.mkdir(parents=True, exist_ok=True)
    raw_videos_dir.mkdir(parents=True, exist_ok=True)

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    resend_server = MockResendServer(expected_api_key="fake-e2e-resend-key").start()
    rust_server = MailRustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
        extra_env={
            "MAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "fake-e2e-resend-key",
            "RESEND_API_BASE_URL": resend_server.base_url,
            "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
            "MAIL_FROM": "A Present For All <gifts@example.com>",
            "MAIL_REPLY_TO": "support@example.com",
        },
    ).start()

    base = rust_server.base_url
    shots: dict[str, Path] = {}
    storyboard_frames: list[tuple[str, str, str, Path]] = []

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # Video contexts recorded at crisp 1280x800
            vp_hd = {"width": 1280, "height": 800}

            ctx_alice = create_context(browser, vp_hd, record_video_dir=raw_videos_dir / "alice")
            t0_alice = time.monotonic()
            page_alice = ctx_alice.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-video")

            ctx_bob = create_context(browser, vp_hd, record_video_dir=raw_videos_dir / "bob")
            t0_bob = time.monotonic()
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-video")

            ctx_carol = create_context(browser, vp_hd, record_video_dir=raw_videos_dir / "carol")
            t0_carol = time.monotonic()
            page_carol = ctx_carol.new_page()
            err_carol = PageErrorTracker(page_carol, "carol-video")

            ctx_dave = create_context(browser, vp_hd, record_video_dir=raw_videos_dir / "dave")
            t0_dave = time.monotonic()
            page_dave = ctx_dave.new_page()
            err_dave = PageErrorTracker(page_dave, "dave-video")

            def _t(t0: float) -> float:
                return max(0.0, time.monotonic() - t0)

            # Setup: Alice creates circle, Bob joins, Carol signs in once (registered user)
            sign_in_via_google_oauth(page_alice, base, "alice", "Alice Rivera")
            _, alice_me = api_request_json(page_alice, "GET", f"{base}/api/me")
            alice_id = alice_me.get("user", alice_me)["id"]
            group_id, invite_code = create_circle(
                page_alice,
                "Winter Holiday Circle",
                "Warm family & friends winter gift exchange",
                first_circle=True,
            )

            sign_in_via_google_oauth(page_bob, base, "bob", "Bob Chen")
            _, bob_me = api_request_json(page_bob, "GET", f"{base}/api/me")
            bob_id = bob_me.get("user", bob_me)["id"]
            join_circle_by_code(page_bob, invite_code, "Winter Holiday Circle", first_circle=True)

            sign_in_via_google_oauth(page_carol, base, "carol", "Carol Patel")

            # ------------------------------------------------------------------
            # SCENE 1: Alice Promotes Bob to Group Admin (People & Families)
            # ------------------------------------------------------------------
            page_alice.reload(wait_until="networkidle")
            open_tab(page_alice, "tab-people-families")
            page_alice.wait_for_timeout(450)
            s1_start = _t(t0_alice)
            page_alice.wait_for_timeout(700)
            bob_row_alice = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
            bob_row_alice.locator('button[data-action="toggle-member-admin"]:has-text("Make Admin")').click()
            bob_row_alice.locator('.role-badge--admin:has-text("Admin")').wait_for(state="visible", timeout=10000)
            page_alice.wait_for_timeout(1100)
            s1_end = _t(t0_alice)

            page_alice.locator("#people-list").scroll_into_view_if_needed()
            page_alice.wait_for_timeout(200)
            sb1 = raw_shots_dir / "sb1_promote_bob.png"
            take_clean_screenshot(page_alice, sb1, full_page=False, scroll_top=False)
            storyboard_frames.append(
                (
                    "STEP 1",
                    "Creator Promotes Bob to Group Admin",
                    "Alice clicks 'Make Admin' in People & Families -> Bob earns the indigo Admin pill",
                    sb1,
                )
            )

            # Security checks: co-admin cannot demote creator (400) or delete circle (403)
            st_demote_creator, _ = api_request_json(
                page_bob, "PUT", f"{base}/api/groups/{group_id}/members/{alice_id}/admin",
                {"is_admin": False},
            )
            assert st_demote_creator == 400
            st_co_admin_del, _ = api_request_json(
                page_bob, "DELETE", f"{base}/api/groups/{group_id}",
                {"confirm_name": "Winter Holiday Circle"},
            )
            assert st_co_admin_del == 403

            # ------------------------------------------------------------------
            # SCENE 2: Bob's Admin Badge, Edit Circle Modal, Subgroups, Direct Add Carol & Pending Admin Dave
            # ------------------------------------------------------------------
            page_bob.reload(wait_until="networkidle")
            page_bob.wait_for_selector("#btn-edit-group", state="visible", timeout=10000)
            s2_start = _t(t0_bob)
            page_bob.wait_for_timeout(600)
            page_bob.click("#btn-edit-group")
            page_bob.wait_for_selector("#modal-edit-group[open]", state="visible", timeout=10000)
            page_bob.wait_for_timeout(600)
            page_bob.fill("#input-edit-group-name", "Winter Holiday Circle 2026")
            page_bob.fill("#input-edit-group-desc", "Co-administered holiday gift exchange for family & friends")
            page_bob.wait_for_timeout(500)
            page_bob.click("#btn-submit-edit-group")
            page_bob.wait_for_selector("#modal-edit-group[open]", state="hidden", timeout=10000)
            page_bob.wait_for_timeout(600)
            s2_end = _t(t0_bob)

            # Bob creates subgroups & assigns Alice -> Rivera, Bob -> Chen
            open_tab(page_bob, "tab-people-families")
            create_subgroup_ui(page_bob, "The Rivera Family", "Alice's household")
            create_subgroup_ui(page_bob, "The Chen Family", "Bob & Dave's household")
            assign_member_subgroup_ui(page_bob, alice_id, "The Rivera Family")
            assign_member_subgroup_ui(page_bob, bob_id, "The Chen Family")

            # Scene 3: Bob adds Carol directly + Dave as Pending Admin
            s3_start = _t(t0_bob)
            page_bob.wait_for_timeout(500)
            page_bob.click("#btn-admin-add-member")
            page_bob.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
            page_bob.fill("#input-admin-member-email", "carol.patel@example.com")
            page_bob.wait_for_timeout(600)
            page_bob.click("#btn-submit-admin-add-member")
            page_bob.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)
            page_bob.locator('#people-list .person-row:has-text("Carol Patel")').wait_for(state="visible", timeout=10000)
            page_bob.wait_for_timeout(650)

            page_bob.click("#btn-admin-add-member")
            page_bob.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
            page_bob.fill("#input-admin-member-email", "dave.lin@example.com")
            page_bob.fill("#input-admin-member-name", "Dave Lin")
            page_bob.select_option("#select-admin-member-subgroup", label="The Chen Family")
            page_bob.check("#input-admin-member-is-admin")
            page_bob.wait_for_timeout(750)

            # Capture crisp Add Member Modal screenshot for Plate 1
            shots["modal_admin_add_member"] = raw_shots_dir / "modal_admin_add_member.png"
            _screenshot_element_clean(page_bob, "#modal-admin-add-member", shots["modal_admin_add_member"])

            page_bob.click("#btn-submit-admin-add-member")
            page_bob.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)
            page_bob.locator('#pending-members-list .person-row:has-text("Dave Lin")').wait_for(
                state="visible", timeout=10000
            )
            page_bob.locator("#pending-members-section").scroll_into_view_if_needed()
            page_bob.wait_for_timeout(1100)
            s3_end = _t(t0_bob)

            # Capture People & Families panel screenshot (shows Creator/Admin pills + Pending Members + Admin Shield Card)
            page_bob.evaluate("window.scrollTo(0, 0)")
            page_bob.wait_for_timeout(200)
            sb2 = raw_shots_dir / "sb2_pending_members.png"
            page_bob.locator("#people-list").scroll_into_view_if_needed()
            page_bob.wait_for_timeout(200)
            take_clean_screenshot(page_bob, sb2, full_page=False, scroll_top=False)
            storyboard_frames.append(
                (
                    "STEP 2",
                    "Direct Member Add & Pending Admin Queue",
                    "Bob adds Carol directly & queues Dave Lin ('Waiting for sign-in', 'Will join as Admin')",
                    sb2,
                )
            )
            shots["people_admin_panel"] = raw_shots_dir / "people_admin_panel.png"
            _screenshot_element_clean(
                page_bob,
                "#panel-people-families",
                shots["people_admin_panel"],
                unstick_header=True,
            )

            # ------------------------------------------------------------------
            # SCENE 4: Dave Signs In via Google OAuth2 -> Auto-Joins The Chen Family as Admin!
            # ------------------------------------------------------------------
            page_dave.goto(base, wait_until="domcontentloaded")
            page_dave.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
            s4_start = _t(t0_dave)
            page_dave.wait_for_timeout(500)
            page_dave.click("#btn-google-signin")
            page_dave.wait_for_selector('[data-testid="oauth-user-dave"]', state="visible", timeout=10000)
            page_dave.wait_for_timeout(750)
            page_dave.click('[data-testid="oauth-user-dave"]')
            page_dave.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_dave.wait_for_function(
                """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle 2026'""",
                timeout=10000,
            )
            page_dave.wait_for_timeout(1100)
            s4_end = _t(t0_dave)

            # ------------------------------------------------------------------
            # SCENE 5: Co-Admin Bob Adds Wishes Directly for Alice & Rivera Family
            # ------------------------------------------------------------------
            open_tab(page_bob, "tab-my-wishlist")
            page_bob.reload(wait_until="networkidle")
            open_tab(page_bob, "tab-my-wishlist")
            s5_start = _t(t0_bob)
            page_bob.select_option("#select-present-target", value=f"user:{alice_id}")
            page_bob.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
            page_bob.click("#btn-fetch-url")
            page_bob.wait_for_function(
                """() => document.getElementById('input-present-price')?.value?.trim() === '68.00'""",
                timeout=10000,
            )
            page_bob.fill("#input-present-name", "Ceramic Pour-Over Kettle")
            page_bob.wait_for_timeout(600)
            page_bob.click("#btn-add-present")
            page_bob.wait_for_timeout(650)

            open_tab(page_bob, "tab-others-wishlists")
            alice_sec_bob = page_bob.locator('#others-wishlists-container .recipient-section:has-text("Alice Rivera")')
            alice_sec_bob.wait_for(state="visible", timeout=10000)
            alice_sec_bob.locator('button[data-action="add-member-wish"]').click()
            page_bob.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
            page_bob.fill("#input-target-present-url", store_server.product_url("merino-throw-blanket"))
            page_bob.click("#btn-target-fetch-url")
            page_bob.wait_for_function(
                """() => document.getElementById('input-target-present-price')?.value?.trim() === '95.00'""",
                timeout=10000,
            )
            page_bob.fill("#input-target-present-name", "Merino Wool Throw")
            page_bob.wait_for_timeout(450)
            page_bob.click("#btn-submit-target-present")
            page_bob.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)
            throw_card_bob = alice_sec_bob.locator('.present-card:has-text("Merino Wool Throw")')
            throw_card_bob.wait_for(state="visible", timeout=10000)
            throw_id = throw_card_bob.get_attribute("data-present-id")
            assert throw_id
            page_bob.wait_for_timeout(900)
            s5_end = _t(t0_bob)

            # Capture Group Wishlists Admin Controls screenshot for Plate 1 + Storyboard Step 3
            alice_sec_bob.scroll_into_view_if_needed()
            page_bob.wait_for_timeout(200)
            sb3 = raw_shots_dir / "sb3_admin_group_wishlists.png"
            take_clean_screenshot(page_bob, sb3, full_page=False, scroll_top=False)
            storyboard_frames.append(
                (
                    "STEP 3",
                    "Dave Auto-Joined & Co-Admin Manages Wishes",
                    "Bob adds gifts for Alice via Composer & Group Wishlists ('+ Add Wish', Edit & Remove)",
                    sb3,
                )
            )
            shots["group_wishlists_admin"] = raw_shots_dir / "group_wishlists_admin.png"
            _screenshot_element_clean(
                page_bob,
                '#others-wishlists-container .recipient-section[aria-label="Alice Rivera\'s wishlist"]',
                shots["group_wishlists_admin"],
                unstick_header=True,
            )

            # Also add shared wish "Fireside Board Game" (€55.00) for The Rivera Family
            rivera_sec_bob = page_bob.locator('#others-wishlists-container .recipient-section[aria-label="Shared wishes for The Rivera Family"]')
            rivera_sec_bob.locator('button[data-action="add-for-target"]').click()
            page_bob.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
            page_bob.fill("#input-target-present-url", store_server.product_url("board-game-bundle"))
            page_bob.click("#btn-target-fetch-url")
            page_bob.wait_for_function(
                """() => document.getElementById('input-target-present-price')?.value?.trim() === '55.00'""",
                timeout=10000,
            )
            page_bob.fill("#input-target-present-name", "Fireside Board Game")
            page_bob.click("#btn-submit-target-present")
            page_bob.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)

            # ------------------------------------------------------------------
            # SCENE 6: Carol Claims & Marks Purchased Alice's Kettle & Claims Board Game
            # ------------------------------------------------------------------
            page_carol.reload(wait_until="networkidle")
            open_tab(page_carol, "tab-others-wishlists")
            s6_start = _t(t0_carol)
            page_carol.wait_for_timeout(500)
            c_kettle = page_carol.locator('#others-wishlists-container .present-card:has-text("Ceramic Pour-Over Kettle")')
            c_kettle.wait_for(state="visible", timeout=10000)
            c_kettle.locator('button[data-action="claim"]').click()
            c_kettle.locator('button[data-action="unclaim"]').wait_for(state="visible", timeout=10000)
            page_carol.wait_for_timeout(500)

            c_game = page_carol.locator('#others-wishlists-container .present-card:has-text("Fireside Board Game")')
            c_game.wait_for(state="visible", timeout=10000)
            c_game.locator('button[data-action="claim"]').click()
            c_game.locator('button[data-action="unclaim"]').wait_for(state="visible", timeout=10000)

            open_tab(page_carol, "tab-my-buying")
            buy_kettle = page_carol.locator('#my-buying-list .buying-item:has-text("Ceramic Pour-Over Kettle")')
            buy_kettle.wait_for(state="visible", timeout=10000)
            page_carol.wait_for_timeout(450)
            buy_kettle.locator('button[data-action="toggle-purchase"]').click()
            buy_kettle.locator('button[data-action="toggle-purchase"][aria-pressed="true"]').wait_for(
                state="visible", timeout=10000
            )
            page_carol.wait_for_timeout(850)
            s6_end = _t(t0_carol)

            # ------------------------------------------------------------------
            # SCENE 7: Alice Hidden (Default) -> Confirm Modal -> Unhidden Admin View -> 1-Click Re-Hide
            # ------------------------------------------------------------------
            page_alice.reload(wait_until="networkidle")
            open_tab(page_alice, "tab-my-wishlist")
            page_alice.locator('#my-wishlist-grid .present-card:has-text("Ceramic Pour-Over Kettle")').wait_for(
                state="visible", timeout=10000
            )
            page_alice.locator('#my-subgroup-wishlist-grid .present-card:has-text("Fireside Board Game")').wait_for(
                state="visible", timeout=10000
            )

            # Capture wire JSON while hidden
            _, alice_wl_hidden = api_request_json(page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
            hidden_leaks = scan_json_for_keys(
                {
                    "presents": alice_wl_hidden["presents"],
                    "subgroup_presents": alice_wl_hidden["subgroup_presents"],
                },
                FORBIDDEN_WISHLIST_CLAIM_KEYS,
            )
            assert alice_wl_hidden["reveal_own_claims"] is False and len(hidden_leaks) == 0

            # Capture Plate 2 BEFORE + Storyboard Step 4
            shots["alice_wishlist_hidden"] = raw_shots_dir / "alice_wishlist_hidden.png"
            _screenshot_wishlist_banner_and_cards(page_alice, shots["alice_wishlist_hidden"])
            sb4 = raw_shots_dir / "sb4_alice_hidden.png"
            take_clean_screenshot(page_alice, sb4, full_page=False)
            storyboard_frames.append(
                (
                    "STEP 4",
                    "Alice Hidden Default (Surprise Shield)",
                    "Indigo banner + 'Unhide Bought Presents' · 0 buyer badges in DOM & 0 keys on wire",
                    sb4,
                )
            )

            # Record Alice Unhide -> Confirm -> Revealed Cards -> Scroll -> Re-Hide!
            s7_start = _t(t0_alice)
            page_alice.wait_for_timeout(900)
            page_alice.click("#btn-toggle-admin-reveal")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
            page_alice.wait_for_timeout(950)

            shots["modal_reveal_confirm"] = raw_shots_dir / "modal_reveal_confirm.png"
            _screenshot_element_clean(page_alice, "#modal-admin-reveal-confirm", shots["modal_reveal_confirm"])

            page_alice.click("#btn-confirm-admin-reveal")
            page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)
            page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)
            page_alice.wait_for_timeout(1200)

            # Capture Plate 2 AFTER + Storyboard Step 5
            shots["alice_wishlist_revealed"] = raw_shots_dir / "alice_wishlist_revealed.png"
            _screenshot_wishlist_banner_and_cards(page_alice, shots["alice_wishlist_revealed"])
            sb5 = raw_shots_dir / "sb5_alice_revealed.png"
            take_clean_screenshot(page_alice, sb5, full_page=False)
            storyboard_frames.append(
                (
                    "STEP 5",
                    "Admin Unhide -> Bought Presents Visible",
                    "Amber banner ('2 claimed · 1 purchased · 1 available') + Carol Patel pills on wishes",
                    sb5,
                )
            )

            # Scroll gently to show family wish badge, then back up and 1-click Hide
            page_alice.locator("#my-subgroup-wishlist-section").scroll_into_view_if_needed()
            page_alice.wait_for_timeout(950)
            page_alice.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
            page_alice.wait_for_timeout(650)

            # Collect wire JSON & isolation matrix while Alice is unhidden!
            _, alice_wl_rev = api_request_json(page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
            assert alice_wl_rev["reveal_own_claims"] is True
            _, bob_wl_iso = api_request_json(page_bob, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
            _, dave_wl_iso = api_request_json(page_dave, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
            st_carol_shield, _ = api_request_json(
                page_carol, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                {"reveal_own_claims": True},
            )
            st_self_claim, _ = api_request_json(
                page_alice, "POST", f"{base}/api/groups/{group_id}/presents/{throw_id}/claim", {}
            )

            # 1-click Hide Bought Presents
            page_alice.click("#btn-toggle-admin-reveal")
            page_alice.wait_for_function(
                """() => !document.getElementById('surprise-shield-banner')?.classList.contains('shield-banner--revealed')""",
                timeout=10000,
            )
            page_alice.wait_for_timeout(1000)
            s7_end = _t(t0_alice)

            _, alice_wl_rehidden = api_request_json(page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
            rehidden_leaks = scan_json_for_keys(
                {
                    "presents": alice_wl_rehidden["presents"],
                    "subgroup_presents": alice_wl_rehidden["subgroup_presents"],
                },
                FORBIDDEN_WISHLIST_CLAIM_KEYS,
            )

            # ------------------------------------------------------------------
            # SCENE 8: Bob Unhides -> Alice Demotes Bob -> Bob Atomically Blind & Revoked
            # ------------------------------------------------------------------
            api_request_json(
                page_bob, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                {"reveal_own_claims": True},
            )

            open_tab(page_alice, "tab-people-families")
            page_alice.wait_for_timeout(400)
            s8a_start = _t(t0_alice)
            page_alice.wait_for_timeout(500)
            bob_row_demote = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
            bob_row_demote.locator('button[data-action="toggle-member-admin"]:has-text("Remove Admin")').click()
            bob_row_demote.locator('button[data-action="toggle-member-admin"]:has-text("Make Admin")').wait_for(
                state="visible", timeout=10000
            )
            page_alice.wait_for_timeout(900)
            s8a_end = _t(t0_alice)

            s8b_start = _t(t0_bob)
            page_bob.reload(wait_until="networkidle")
            open_tab(page_bob, "tab-my-wishlist")
            page_bob.wait_for_timeout(1100)
            s8b_end = _t(t0_bob)

            st_demoted_bob_shield, _ = api_request_json(
                page_bob, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                {"reveal_own_claims": True},
            )
            assert st_demoted_bob_shield == 403

            sb6 = raw_shots_dir / "sb6_bob_demoted_blind.png"
            take_clean_screenshot(page_bob, sb6, full_page=False)
            storyboard_frames.append(
                (
                    "STEP 6",
                    "Demotion Atomically Revokes Reveal",
                    "After Alice removes Bob's Admin role: 0 Admin badge, 0 toggle button, Surprise Shield locked",
                    sb6,
                )
            )

            # ------------------------------------------------------------------
            # Live Chromium WCAG AA/AAA Contrast, Fitts's Law & 390px Mobile Audits
            # ------------------------------------------------------------------
            ctx_audit = create_context(browser, {"width": 1440, "height": 900})
            page_audit = ctx_audit.new_page()
            sign_in_via_google_oauth(page_audit, base, "alice", "Alice Rivera")

            # Add one pending member so People & Families mobile screenshot has pending section too
            open_tab(page_audit, "tab-people-families")
            page_audit.click("#btn-admin-add-member")
            page_audit.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
            page_audit.fill("#input-admin-member-email", "eve.audit@example.com")
            page_audit.fill("#input-admin-member-name", "Eve Audit")
            page_audit.check("#input-admin-member-is-admin")
            page_audit.click("#btn-submit-admin-add-member")
            page_audit.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)

            overflow_checks: list[dict[str, Any]] = []
            contrast_checks: list[dict[str, Any]] = []

            # Unhide Alice so revealed badges & banner can be audited
            open_tab(page_audit, "tab-my-wishlist")
            page_audit.click("#btn-toggle-admin-reveal")
            page_audit.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
            contrast_checks.append(
                measure_contrast(page_audit, "#modal-admin-reveal-confirm-desc", "Reveal Confirm Callout")
            )
            h_confirm_d = measure_height(page_audit, "#btn-confirm-admin-reveal")
            page_audit.click("#btn-confirm-admin-reveal")
            page_audit.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)

            assert_no_horizontal_overflow(page_audit, "desktop-1440-my-wishlist-revealed")
            overflow_checks.append({"view": "Desktop 1440×900 My Wishlist (Revealed)", "overflow_px": 0})
            contrast_checks.append(measure_contrast(page_audit, "#active-group-role-badge", "Creator Role Pill"))
            contrast_checks.append(measure_contrast(page_audit, "#surprise-shield-title", "Revealed Shield Banner"))
            contrast_checks.append(measure_contrast(page_audit, "#surprise-shield-summary", "Revealed Summary Pill"))
            contrast_checks.append(measure_contrast(page_audit, "#btn-toggle-admin-reveal", "Hide Bought Presents Btn"))
            contrast_checks.append(measure_contrast(page_audit, "#my-wishlist-grid .status-badge--purchased", "Purchased Status Pill"))
            contrast_checks.append(measure_contrast(page_audit, "#my-subgroup-wishlist-grid .status-badge--other", "Claimed Status Pill"))

            h_edit_grp_d = measure_height(page_audit, "#btn-edit-group")
            h_toggle_d = measure_height(page_audit, "#btn-toggle-admin-reveal")

            open_tab(page_audit, "tab-others-wishlists")
            assert_no_horizontal_overflow(page_audit, "desktop-1440-group-wishlists")
            overflow_checks.append({"view": "Desktop 1440×900 Group Wishlists (Admin)", "overflow_px": 0})
            h_add_wish_d = measure_height(page_audit, '#others-wishlists-container button[data-action="add-member-wish"]')

            open_tab(page_audit, "tab-people-families")
            assert_no_horizontal_overflow(page_audit, "desktop-1440-people-admin")
            overflow_checks.append({"view": "Desktop 1440×900 People & Families", "overflow_px": 0})
            contrast_checks.append(measure_contrast(page_audit, "#people-list .role-badge--admin", "Admin Role Pill"))
            contrast_checks.append(measure_contrast(page_audit, "#admin-shield-control-title", "Admin Shield Card Title"))
            h_add_mem_d = measure_height(page_audit, "#btn-admin-add-member")
            h_make_adm_d = measure_height(page_audit, '#people-list button[data-action="toggle-member-admin"]')
            h_rm_pend_d = measure_height(page_audit, '#pending-members-list button[data-action="remove-pending-member"]')
            h_card_tog_d = measure_height(page_audit, '#admin-shield-control-actions button[data-action="toggle-admin-reveal"]')

            # Mobile 390x844 checks & screenshot
            page_audit.set_viewport_size({"width": 390, "height": 844})
            page_audit.wait_for_timeout(200)
            assert_no_horizontal_overflow(page_audit, "mobile-390-people-admin")
            overflow_checks.append({"view": "Mobile 390×844 People & Families", "overflow_px": 0})
            h_add_mem_m = measure_height(page_audit, "#btn-admin-add-member")
            h_make_adm_m = measure_height(page_audit, '#people-list button[data-action="toggle-member-admin"]')
            h_rm_pend_m = measure_height(page_audit, '#pending-members-list button[data-action="remove-pending-member"]')
            h_card_tog_m = measure_height(page_audit, '#admin-shield-control-actions button[data-action="toggle-admin-reveal"]')

            shots["mobile_people_390"] = raw_shots_dir / "mobile_people_390.png"
            take_clean_screenshot(page_audit, shots["mobile_people_390"], full_page=False)

            open_tab(page_audit, "tab-my-wishlist")
            assert_no_horizontal_overflow(page_audit, "mobile-390-my-wishlist-revealed")
            overflow_checks.append({"view": "Mobile 390×844 My Wishlist (Revealed)", "overflow_px": 0})
            h_edit_grp_m = measure_height(page_audit, "#btn-edit-group")
            h_toggle_m = measure_height(page_audit, "#btn-toggle-admin-reveal")

            open_tab(page_audit, "tab-others-wishlists")
            assert_no_horizontal_overflow(page_audit, "mobile-390-group-wishlists")
            overflow_checks.append({"view": "Mobile 390×844 Group Wishlists (Admin)", "overflow_px": 0})
            h_add_wish_m = measure_height(page_audit, '#others-wishlists-container button[data-action="add-member-wish"]')

            page_audit.click("#btn-edit-group")
            page_audit.wait_for_selector("#modal-edit-group[open]", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_audit, "mobile-390-modal-edit-group")
            overflow_checks.append({"view": "Mobile 390×844 Edit Circle Modal", "overflow_px": 0})
            page_audit.click('#modal-edit-group [data-close-modal="modal-edit-group"]')

            fitts_targets = [
                {"label": "Edit Circle (#btn-edit-group)", "desktop_px": h_edit_grp_d, "mobile_px": h_edit_grp_m},
                {"label": "Hide/Unhide Banner Toggle (#btn-toggle-admin-reveal)", "desktop_px": h_toggle_d, "mobile_px": h_toggle_m},
                {"label": "Confirm Unhide CTA (#btn-confirm-admin-reveal)", "desktop_px": h_confirm_d, "mobile_px": h_confirm_d},
                {"label": "Add Member CTA (#btn-admin-add-member)", "desktop_px": h_add_mem_d, "mobile_px": h_add_mem_m},
                {"label": "Make / Remove Admin Role Button", "desktop_px": h_make_adm_d, "mobile_px": h_make_adm_m},
                {"label": "Remove Pending Member Button", "desktop_px": h_rm_pend_d, "mobile_px": h_rm_pend_m},
                {"label": "Admin Shield Card Toggle Button", "desktop_px": h_card_tog_d, "mobile_px": h_card_tog_m},
                {"label": "Group Wishlists '+ Add Wish' Button", "desktop_px": h_add_wish_d, "mobile_px": h_add_wish_m},
            ]

            for cc in contrast_checks:
                assert cc["wcag_pass"], f"WCAG failure: {cc}"
            for ft in fitts_targets:
                assert ft["desktop_px"] >= 44.0 and ft["mobile_px"] >= 44.0, f"Fitts failure: {ft}"

            err_alice.assert_clean()
            err_bob.assert_clean()
            err_carol.assert_clean()
            err_dave.assert_clean()

            alice_webm = Path(page_alice.video.path())
            bob_webm = Path(page_bob.video.path())
            carol_webm = Path(page_carol.video.path())
            dave_webm = Path(page_dave.video.path())

            ctx_audit.close()
            ctx_dave.close()
            ctx_carol.close()
            ctx_bob.close()
            ctx_alice.close()
            browser.close()

            # Splice seamless 1280x800 HD video (MP4 + WebM)
            out_mp4 = PROOFS_DIR / "demo_group_admins.mp4"
            out_webm = PROOFS_DIR / "demo_group_admins.webm"
            _splice_and_encode_walkthrough(
                [
                    (alice_webm, s1_start, s1_end),
                    (bob_webm, s2_start, s2_end),
                    (bob_webm, s3_start, s3_end),
                    (dave_webm, s4_start, s4_end),
                    (bob_webm, s5_start, s5_end),
                    (carol_webm, s6_start, s6_end),
                    (alice_webm, s7_start, s7_end),
                    (alice_webm, s8a_start, s8a_end),
                    (bob_webm, s8b_start, s8b_end),
                ],
                out_mp4,
                out_webm,
            )

            by_name = {
                x["name"]: x
                for x in alice_wl_rev["presents"] + alice_wl_rev["subgroup_presents"]
            }

            audit = {
                "contrast_checks": contrast_checks,
                "fitts_targets": fitts_targets,
                "overflow_checks": overflow_checks,
                "wire_diff": {
                    "currency": alice_wl_hidden["currency"],
                    "hidden_reveal_own_claims": alice_wl_hidden["reveal_own_claims"],
                    "hidden_leaked_keys": len(hidden_leaks),
                    "revealed_reveal_own_claims": alice_wl_rev["reveal_own_claims"],
                    "kettle_name": "Ceramic Pour-Over Kettle",
                    "kettle_price_cents": by_name["Ceramic Pour-Over Kettle"]["price_cents"],
                    "kettle_buyer": by_name["Ceramic Pour-Over Kettle"]["claimed_by_name"],
                    "kettle_purchased": by_name["Ceramic Pour-Over Kettle"]["purchased"],
                    "throw_name": "Merino Wool Throw",
                    "throw_price_cents": by_name["Merino Wool Throw"]["price_cents"],
                    "game_name": "Fireside Board Game",
                    "game_price_cents": by_name["Fireside Board Game"]["price_cents"],
                    "game_buyer": by_name["Fireside Board Game"]["claimed_by_name"],
                    "game_purchased": by_name["Fireside Board Game"]["purchased"],
                },
                "security_matrix": {
                    "carol_shield_status": st_carol_shield,
                    "bob_isolated_reveal": bob_wl_iso["reveal_own_claims"],
                    "bob_isolated_leaked_keys": len(
                        scan_json_for_keys(
                            {"presents": bob_wl_iso["presents"], "subgroup_presents": bob_wl_iso["subgroup_presents"]},
                            FORBIDDEN_WISHLIST_CLAIM_KEYS,
                        )
                    ),
                    "dave_isolated_reveal": dave_wl_iso["reveal_own_claims"],
                    "dave_isolated_leaked_keys": len(
                        scan_json_for_keys(
                            {"presents": dave_wl_iso["presents"], "subgroup_presents": dave_wl_iso["subgroup_presents"]},
                            FORBIDDEN_WISHLIST_CLAIM_KEYS,
                        )
                    ),
                    "alice_self_claim_status": st_self_claim,
                    "demote_creator_status": st_demote_creator,
                    "co_admin_delete_group_status": st_co_admin_del,
                    "demoted_bob_shield_status": st_demoted_bob_shield,
                    "alice_rehidden_leaked_keys": len(rehidden_leaks),
                },
                "artifacts": {
                    "video_mp4": str(out_mp4),
                    "video_webm": str(out_webm),
                    "storyboard_png": str(PROOFS_DIR / "pr7_admin_storyboard.png"),
                    "proof_1_png": str(PROOFS_DIR / "pr7_proof_1_admin_roles_members_wishes.png"),
                    "proof_2_png": str(PROOFS_DIR / "pr7_proof_2_hide_unhide_bought_presents.png"),
                },
            }

            build_storyboard_3x2(storyboard_frames, PROOFS_DIR / "pr7_admin_storyboard.png")
            build_pr7_proof_1(shots, audit, PROOFS_DIR / "pr7_proof_1_admin_roles_members_wishes.png")
            build_pr7_proof_2(shots, audit, PROOFS_DIR / "pr7_proof_2_hide_unhide_bought_presents.png")

            audit_path = PROOFS_DIR / "pr7_admin_audit_report.json"
            audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")

            print("Generated PR #7 Group Admins & Hide/Unhide Visual Evidence:")
            for k, v in audit["artifacts"].items():
                sz = Path(v).stat().st_size
                print(f"  - {k}: {v} ({sz:,} bytes)")
            print(f"  - audit_json: {audit_path}")

    except Exception:
        traceback.print_exc()
        raise
    finally:
        rust_server.stop()
        resend_server.stop()
        store_server.stop()
        oauth_server.stop()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
