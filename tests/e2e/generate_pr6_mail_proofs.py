"""
PR #6 Third-Party Email Capabilities (Resend) — HD Walkthrough Video, 3x2 Storyboard & 2 Proof Plates.

Generates publication-grade visual evidence (zero browser DOM overlays, crisp Pillow captions BELOW frames):
  1. proofs/demo_third_party_mail.mp4 (1280x800 H.264) & proofs/demo_third_party_mail.webm (VP9)
     Smooth multi-user walkthrough covering Clean Landing & Resend status, Mail & Notifications + Test Email,
     Email Invite -> Bob /?invite= deep-link -> Join -> MemberJoined, Organizer Wishlist Reminder,
     Bob's Shopping List export, Live Chromium-rendered HTML emails from Mock Resend, and Surprise Shield
     buyer alert isolation (Bob sees Claimed Wish Updated; Alice sees ZERO trace).
  2. proofs/pr6_proof_1_mail_settings_and_actions.png
     Composite plate: Email & Notifications modal (Resend Connected + re_mock_0001 + preferences + activity),
     Invite by Email modal (/?invite= preview & Grandma Elena quick-pick), Organizer Wishlist Reminder modal,
     Mobile 390x844 fit (0px overflow), and live Chromium WCAG AA/AAA contrast & Fitts's Law (>= 44px) tables.
  3. proofs/pr6_proof_2_rendered_emails_and_surprise_shield.png
     Composite plate: ACTUAL rendered HTML emails in Chromium served from Mock Resend (Circle Invite,
     Bob's Private Shopping List & Budget, Buyer-Only Claimed Wish Edited alert), Verbatim Resend
     wire-protocol capture panel, and Surprise Shield isolation comparison matrix.
  4. proofs/pr6_mail_storyboard.png
     Clean 3x2 storyboard of 6 unobstructed 1280x800 frames with dedicated dark-espresso footer strips.
  5. proofs/pr6_mail_audit_report.json
     Machine-readable WCAG contrast, Fitts's Law, overflow, and Resend wire-capture summary.

Run directly:
  python3 tests/e2e/generate_pr6_mail_proofs.py
"""

from __future__ import annotations

import json
import math
import re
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

EXPECTED_RESEND_KEY = "fake-e2e-resend-key"
EXPECTED_MAIL_FROM = "A Present For All <gifts@example.com>"
EXPECTED_REPLY_TO = "support@example.com"


# ---------------------------------------------------------------------------
# Color, Contrast, Fonts & Pillow Drawing Helpers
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


def rgb_to_hex(rgb: tuple[float, float, float]) -> str:
    return "#{:02X}{:02X}{:02X}".format(int(round(rgb[0])), int(round(rgb[1])), int(round(rgb[2])))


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
                text: (el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 44),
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
        "sample_text": raw["text"],
        "fg_hex": rgb_to_hex(eff_fg),
        "bg_hex": rgb_to_hex(eff_bg),
        "contrast_ratio": ratio,
        "wcag_grade": grade,
        "wcag_pass": ratio >= aa,
        "font_size_px": round(fs, 1),
    }


def measure_height(page: Page, selector: str) -> float:
    box = page.locator(selector).bounding_box()
    assert box is not None, f"Element {selector} has no bounding box"
    return round(float(box["height"]), 1)


def _font(size: int | float, bold: bool = False, serif: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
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


def _draw_header(canvas: Image.Image, title: str, subtitle: str, badge_text: str, badge_color: str = "#246342") -> int:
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


def _screenshot_element_clean(page: Page, selector: str, out_path: Path) -> None:
    page.evaluate(
        """() => {
            const tc = document.getElementById('toast-container');
            if (tc) tc.replaceChildren();
        }"""
    )
    page.wait_for_timeout(120)
    page.locator(selector).first.screenshot(path=str(out_path))


# ---------------------------------------------------------------------------
# App Setup Helpers
# ---------------------------------------------------------------------------

def _fetch_and_add_present(page: Page, product_url: str, expected_name: str) -> str:
    page.fill("#input-present-url", product_url)
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """(expected) => document.getElementById('input-present-name')?.value?.trim() === expected""",
        arg=expected_name,
        timeout=10000,
    )
    page.click("#btn-add-present")
    card = page.locator(f'#my-wishlist-grid .present-card:has-text("{expected_name}")')
    card.wait_for(state="visible", timeout=10000)
    pid = card.get_attribute("data-present-id")
    assert pid
    return pid


def _fetch_and_submit_target_present(page: Page, product_url: str, expected_name: str) -> None:
    page.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
    page.fill("#input-target-present-url", product_url)
    page.click("#btn-target-fetch-url")
    page.wait_for_function(
        """(expected) => document.getElementById('input-target-present-name')?.value?.trim() === expected""",
        arg=expected_name,
        timeout=10000,
    )
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)


def _create_circle(page: Page, name: str, description: str, first_circle: bool = False) -> tuple[str, str]:
    page.click("#btn-empty-create-group" if first_circle else "#btn-new-group")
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


# ---------------------------------------------------------------------------
# Video Splicing & Transcoding Helpers
# ---------------------------------------------------------------------------

def _splice_and_encode_walkthrough(
    segments: list[tuple[Path, float, float]],
    out_mp4: Path,
    out_webm: Path,
) -> None:
    """Trim exact active scene windows from recorded contexts and splice into seamless HD MP4 + WebM."""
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
            f"scale=1280:800:force_original_aspect_ratio=decrease,pad=1280:800:(ow-iw)/2:(oh-ih)/2,setsar=1[v{idx}]"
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
# 3x2 Storyboard Compositor (Zero Browser Overlays — Captions BELOW Frames!)
# ---------------------------------------------------------------------------

def build_storyboard_3x2(frames: list[tuple[str, str, str, Path]], out_path: Path) -> None:
    cols, rows = 3, 2
    thumb_w, thumb_h = 580, 362
    pad = 24
    header_h = 92
    caption_h = 62
    cell_h = thumb_h + caption_h

    canvas_w = pad + cols * (thumb_w + pad)
    canvas_h = header_h + pad + rows * (cell_h + pad)
    sheet = Image.new("RGB", (canvas_w, canvas_h), "#FAF7F2")
    _draw_header(
        sheet,
        "PR #6 · Third-Party Email Capabilities (Resend) — Multi-User Storyboard",
        "Zero browser overlays · Clean Landing → Mail Settings & Test Email → /?invite= Deep-Link → Organizer Reminder → Live HTML Email → Surprise Shield",
        "6 LIVE CHROMIUM FRAMES · 1280×800",
    )
    draw = ImageDraw.Draw(sheet)

    badge_colors = ["#2C436E", "#246342", "#B8421B", "#8A4B08", "#B8421B", "#246342"]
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

        # Dedicated dark-espresso footer caption strip strictly BELOW the frame
        cy = y + thumb_h
        draw.rectangle([x, cy, x + thumb_w, cy + caption_h], fill="#1E1B18")
        bcol = badge_colors[idx % len(badge_colors)]
        draw.rounded_rectangle([x + 12, cy + 10, x + 82, cy + 32], radius=11, fill=bcol)
        draw.text((x + 22, cy + 15), step_tag, fill="#FFFFFF", font=_font(10.5, bold=True))
        draw.text((x + 92, cy + 12), title, fill="#FAF7F2", font=_font(13, bold=True))
        draw.text((x + 12, cy + 38), detail, fill="#D4C9B8", font=_font(11.5))

    sheet.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 1: Mail Settings, Invite, Reminder, Mobile 390px, WCAG & Fitts
# ---------------------------------------------------------------------------

def build_pr6_proof_1(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    w, h = 1880, 1340
    canvas = Image.new("RGB", (w, h), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #6 Proof 1 · Email & Notifications UI, Actions, Mobile Fit, WCAG & Fitts Audit",
        "Live Resend status badge, verified test delivery (re_mock_0001), deep-link invite with Grandma Elena quick-pick, organizer reminder & 390px mobile fit",
        "100% WCAG AA/AAA · FITTS >= 44px",
        badge_color="#246342",
    )

    # Top Row: 3 crisp element-cropped modals (y: 112..750)
    _paste_framed(
        canvas,
        shots["mail_settings_modal"],
        (32, 112, 668, 750),
        "Email & Notifications Modal · Resend Connected + Test Email + Activity",
        align_v="top",
        badge=("RESEND LIVE", "#246342"),
    )
    _paste_framed(
        canvas,
        shots["email_invite_modal"],
        (686, 112, 1270, 750),
        "Invite to Circle by Email · /?invite= Preview & Quick-Pick Chip",
        align_v="top",
        badge=("DEEP-LINK", "#B8421B"),
    )
    _paste_framed(
        canvas,
        shots["email_reminder_modal"],
        (1288, 112, 1848, 750),
        "Organizer Wishlist Reminder · Surprise Shield",
        align_v="top",
        badge=("ORGANIZER ONLY", "#2C436E"),
    )

    # Bottom Row (y: 770..1308): Left=Mobile 390px, Middle=WCAG Contrast Table, Right=Fitts & Overflow Table
    _paste_framed(
        canvas,
        shots["mobile_mail_settings_390"],
        (32, 770, 420, 1308),
        "Mobile 390×844 · 0px Overflow",
        align_v="center",
        badge=("0px OVERFLOW", "#246342"),
    )

    draw = ImageDraw.Draw(canvas)

    # Middle Panel: Live Chromium WCAG AA/AAA Contrast Audit Table
    wx0, wy0, wx1, wy1 = 440, 770, 1164, 1308
    draw.rounded_rectangle([wx0, wy0, wx1, wy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([wx0 + 2, wy0 + 2, wx1 - 2, wy0 + 40], fill="#F3EDE3")
    draw.text((wx0 + 16, wy0 + 12), "Live Chromium WCAG AA/AAA Contrast Audit (Mail UI)", fill="#1E1B18", font=_font(13.5, bold=True))

    # Table Header
    hy = wy0 + 50
    draw.rectangle([wx0 + 14, hy, wx1 - 14, hy + 28], fill="#FAF7F2")
    draw.text((wx0 + 22, hy + 7), "UI Element", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 300, hy + 7), "FG / BG Swatch", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 510, hy + 7), "Ratio", fill="#59524B", font=_font(11, bold=True))
    draw.text((wx0 + 610, hy + 7), "Grade", fill="#59524B", font=_font(11, bold=True))

    ry = hy + 34
    for idx, cc in enumerate(audit["contrast_checks"][:8]):
        bg_row = "#FFFFFF" if idx % 2 == 0 else "#FCF9F4"
        draw.rectangle([wx0 + 14, ry, wx1 - 14, ry + 48], fill=bg_row, outline="#EFE9DF", width=1)
        draw.text((wx0 + 22, ry + 8), cc["label"], fill="#1E1B18", font=_font(11.5, bold=True))
        short_sel = cc["selector"].replace("#modal-mail-settings ", "")
        draw.text((wx0 + 22, ry + 26), f"{short_sel} ({cc['font_size_px']}px)", fill="#6E655D", font=_font(10, mono=True))

        # Swatches
        draw.rounded_rectangle([wx0 + 300, ry + 13, wx0 + 322, ry + 35], radius=4, fill=cc["fg_hex"], outline="#C8BEB0")
        draw.rounded_rectangle([wx0 + 328, ry + 13, wx0 + 350, ry + 35], radius=4, fill=cc["bg_hex"], outline="#C8BEB0")
        draw.text((wx0 + 358, ry + 17), f"{cc['fg_hex']} / {cc['bg_hex']}", fill="#59524B", font=_font(10.5, mono=True))

        draw.text((wx0 + 510, ry + 16), f"{cc['contrast_ratio']:.2f}:1", fill="#1E1B18", font=_font(12, bold=True, mono=True))
        gcol = "#246342" if cc["wcag_grade"] == "AAA" else "#2C436E"
        draw.rounded_rectangle([wx0 + 610, ry + 12, wx0 + 686, ry + 36], radius=12, fill=gcol)
        draw.text((wx0 + 626, ry + 17), f"PASS {cc['wcag_grade']}", fill="#FFFFFF", font=_font(10, bold=True))
        ry += 52

    # Right Panel: Fitts's Law (>= 44px) & Responsive Overflow Table
    fx0, fy0, fx1, fy1 = 1184, 770, 1848, 1308
    draw.rounded_rectangle([fx0, fy0, fx1, fy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([fx0 + 2, fy0 + 2, fx1 - 2, fy0 + 40], fill="#F3EDE3")
    draw.text((fx0 + 16, fy0 + 12), "Fitts's Law Target Heights (>= 44px) & 0px Overflow Audit", fill="#1E1B18", font=_font(13.5, bold=True))

    hy2 = fy0 + 50
    draw.rectangle([fx0 + 14, hy2, fx1 - 14, hy2 + 28], fill="#FAF7F2")
    draw.text((fx0 + 22, hy2 + 7), "Interactive Control", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 382, hy2 + 7), "Desktop", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 468, hy2 + 7), "Mobile", fill="#59524B", font=_font(11, bold=True))
    draw.text((fx0 + 556, hy2 + 7), "Result", fill="#59524B", font=_font(11, bold=True))

    ry2 = hy2 + 34
    for idx, ft in enumerate(audit["fitts_targets"][:7]):
        bg_row = "#FFFFFF" if idx % 2 == 0 else "#FCF9F4"
        draw.rectangle([fx0 + 14, ry2, fx1 - 14, ry2 + 44], fill=bg_row, outline="#EFE9DF", width=1)
        draw.text((fx0 + 22, ry2 + 14), ft["label"], fill="#1E1B18", font=_font(11.5, bold=True))
        draw.text((fx0 + 382, ry2 + 14), f"{ft['desktop_px']:.1f}px", fill="#1E1B18", font=_font(11.5, mono=True))
        mob_txt = f"{ft['mobile_px']:.1f}px" if ft.get("mobile_px") is not None else "—"
        draw.text((fx0 + 468, ry2 + 14), mob_txt, fill="#1E1B18", font=_font(11.5, mono=True))
        draw.rounded_rectangle([fx0 + 556, ry2 + 10, fx0 + 634, ry2 + 34], radius=12, fill="#246342")
        draw.text((fx0 + 572, ry2 + 15), ">= 44px", fill="#FFFFFF", font=_font(10.5, bold=True))
        ry2 += 48

    # Overflow summary banner at bottom of right panel
    ov_count = len(audit["overflow_checks"])
    draw.rounded_rectangle([fx0 + 16, fy1 - 82, fx1 - 16, fy1 - 16], radius=10, fill="#EAF4EE", outline="#BFE0CD", width=1)
    draw.text((fx0 + 28, fy1 - 68), f"✓ Responsive Layout Verified: 0px horizontal overflow across all {ov_count} views", fill="#1B4D33", font=_font(12, bold=True))
    draw.text((fx0 + 28, fy1 - 44), "Desktop 1440×900 & Mobile 390×844 · Deploy, Mail Settings, Invite, Reminder & Shopping · 0 console errors", fill="#246342", font=_font(10.5))

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 2: Actual Chromium-Rendered HTML Emails + Resend Wire + Surprise Shield
# ---------------------------------------------------------------------------

def build_pr6_proof_2(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    w, h = 1880, 1380
    canvas = Image.new("RGB", (w, h), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #6 Proof 2 · Live Chromium-Rendered Resend HTML Emails & Surprise Shield Proof",
        "Actual warm-editorial HTML emails served straight from Mock Resend POST /emails payloads + verbatim wire protocol + zero-leak buyer isolation",
        "REAL HTML RENDER · ZERO LEAK",
        badge_color="#B8421B",
    )

    # Top Row: 3 ACTUAL Chromium-rendered HTML emails (y: 112..780)
    _paste_framed(
        canvas,
        shots["email_render_invite"],
        (32, 112, 624, 780),
        "(a) Circle Invite Email · Terracotta Join CTA + /?invite= Link",
        align_v="top",
        bg_fill="#F5F0E8",
        badge=("circle_invite", "#B8421B"),
    )
    _paste_framed(
        canvas,
        shots["email_render_shopping"],
        (644, 112, 1236, 780),
        "(b) Bob's Private Shopping List & Budget Email · €200 Plan",
        align_v="top",
        bg_fill="#F5F0E8",
        badge=("shopping_list", "#246342"),
    )
    _paste_framed(
        canvas,
        shots["email_render_edited"],
        (1256, 112, 1848, 780),
        "(c) Buyer-Only Claimed Wish Edited Alert · Strictly to Bob",
        align_v="top",
        bg_fill="#F5F0E8",
        badge=("claimed_wish_edited", "#2C436E"),
    )

    draw = ImageDraw.Draw(canvas)

    # Bottom-Left: Verbatim Resend Wire-Protocol Audit Panel (Dark Terminal Card, ZERO truncation)
    tx0, ty0, tx1, ty1 = 32, 800, 960, 1348
    draw.rounded_rectangle([tx0, ty0, tx1, ty1], radius=12, fill="#1E1B18", outline="#3A342E", width=2)
    draw.rectangle([tx0 + 2, ty0 + 2, tx1 - 2, ty0 + 42], fill="#2B2622")
    draw.text((tx0 + 18, ty0 + 13), "Verbatim Resend REST API Wire-Protocol Capture (POST /emails)", fill="#FAF7F2", font=_font(13.5, bold=True))
    term_badge_txt = f"{audit['resend_summary']['total_deliveries']} DELIVERIES · 0 AUTH ERR"
    tb_font = _font(10, bold=True)
    tb_box = draw.textbbox((0, 0), term_badge_txt, font=tb_font)
    tb_w = (tb_box[2] - tb_box[0]) + 24
    draw.rounded_rectangle([tx1 - tb_w - 14, ty0 + 9, tx1 - 14, ty0 + 33], radius=12, fill="#246342")
    draw.text((tx1 - tb_w - 2, ty0 + 14), term_badge_txt, fill="#FFFFFF", font=tb_font)

    sample = audit["resend_summary"]["sample_envelope"]
    wire_lines = [
        ("HDR", f"POST {sample['endpoint']}  HTTP/1.1"),
        ("HDR", "Authorization: Bearer [REDACTED]   # Verified == RESEND_API_KEY"),
        ("HDR", f"Idempotency-Key: {sample['idempotency_key']}"),
        ("HDR", f"Content-Type: application/json   |   User-Agent: {sample['user_agent']}"),
        ("SEP", ""),
        ("JSON", "{"),
        ("JSON", f'  "from": "{sample["from"]}",'),
        ("JSON", f'  "to": ["{sample["to"][0]}"],'),
        ("JSON", f'  "reply_to": "{sample["reply_to"]}",'),
        ("JSON", f'  "subject": "{sample["subject"]}",'),
        ("JSON", f'  "tags": {json.dumps(sample["tags"])},'),
        ("JSON", f'  "html": "<!DOCTYPE html>... ({sample["html_bytes"]} bytes, warm editorial)",'),
        ("JSON", f'  "text": "... ({sample["text_bytes"]} bytes plaintext fallback)"'),
        ("JSON", "}"),
        ("SEP", ""),
        ("RESP", f'HTTP/1.1 200 OK   {{ "id": "{sample["id"]}" }}'),
        ("SEP", ""),
        ("SUM", "Captured Event IDs (All Verified 200 OK):"),
    ]
    for ev_line in audit["resend_summary"]["delivery_lines"][:8]:
        wire_lines.append(("EV", f"  • {ev_line}"))

    ly = ty0 + 50
    for kind, line in wire_lines:
        if kind == "SEP":
            ly += 5
            continue
        col = {
            "HDR": "#F2C98A",
            "JSON": "#E7E0D6",
            "RESP": "#9BE2B6",
            "SUM": "#F4A582",
            "EV": "#C8D7F0",
        }.get(kind, "#FAF7F2")
        draw.text((tx0 + 18, ly), line, fill=col, font=_font(10.5, bold=(kind in ("RESP", "SUM")), mono=True))
        ly += 18

    # Bottom-Right: Surprise Shield Isolation Comparison Matrix (Bob vs Alice + Subgroup Shield)
    sx0, sy0, sx1, sy1 = 980, 800, 1848, 1348
    draw.rounded_rectangle([sx0, sy0, sx1, sy1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([sx0 + 2, sy0 + 2, sx1 - 2, sy0 + 42], fill="#F3EDE3")
    draw.text((sx0 + 18, sy0 + 13), "Surprise Shield Isolation Matrix (Buyer vs Recipient & Subgroup)", fill="#1E1B18", font=_font(13.5, bold=True))
    draw.rounded_rectangle([sx1 - 154, sy0 + 9, sx1 - 14, sy0 + 33], radius=12, fill="#2C436E")
    draw.text((sx1 - 142, sy0 + 14), "0 LEAKS · 0 ORACLES", fill="#FFFFFF", font=_font(10, bold=True))

    ss = audit["surprise_shield"]
    rows = [
        (
            "Alice Edits Claimed Ceramic Kettle (€68 -> €72)",
            f"Bob received claimed_wish_edited ({ss['bob_edited_id']}) | Alice secret emails: {ss['alice_secret_emails']} | Alice leaked logs: {ss['alice_leaked_logs']}",
            "SHIELDED",
            "#246342",
        ),
        (
            "Bob Requests Private Shopping List Export",
            f"Sent STRICTLY to bob.chen@example.com ({ss['bob_shopping_id']}) | Alice received: 0 | Alice activity trace: 0",
            "PRIVATE",
            "#246342",
        ),
        (
            "Bob Unclaims Rivera Family Shared Board Game Trio",
            f"Carol (outside Rivera Family) received claim_released ({ss['carol_released_id']}) | Alice (in Rivera Family): 0 emails",
            "SUBGROUP OK",
            "#2C436E",
        ),
        (
            "Alice Deletes Claimed Merino Throw Blanket",
            f"Bob received claimed_wish_removed ({ss['bob_removed_id']}) | Alice received: 0 | Fire-and-forget tokio::spawn",
            "ZERO ORACLE",
            "#246342",
        ),
        (
            "Alice's GET /api/groups/:id/my-wishlist JSON",
            f"Scanned all keys for claimed_by / buyer / purchased -> {ss['alice_wishlist_leaked_keys']} leaked fields",
            "0 FIELDS",
            "#246342",
        ),
        (
            "Organizer Wishlist Reminder (zero_wishes)",
            f"Sent ONLY to Carol Patel ({ss['carol_reminder_id']}, 0 wishes) | Bob non-organizer API -> HTTP {ss['bob_reminder_403_status']}",
            "403 GUARD",
            "#8A4B08",
        ),
        (
            "Bob Private Activity vs Alice Private Activity",
            "Bob: shopping_list, wish_edited, wish_removed | Alice: test, invite, joined, reminder (0 buyer)",
            "ISOLATED",
            "#2C436E",
        ),
    ]

    ry = sy0 + 52
    for title, detail, pill, pcol in rows:
        draw.rounded_rectangle([sx0 + 16, ry, sx1 - 16, ry + 62], radius=8, fill="#FAF7F2", outline="#E6DFD3", width=1)
        draw.text((sx0 + 28, ry + 10), title, fill="#1E1B18", font=_font(12, bold=True))
        draw.text((sx0 + 28, ry + 34), detail, fill="#59524B", font=_font(10.5, mono=True))
        draw.rounded_rectangle([sx1 - 132, ry + 17, sx1 - 26, ry + 45], radius=14, fill=pcol)
        pb = draw.textbbox((0, 0), pill, font=_font(10.5, bold=True))
        pw = pb[2] - pb[0]
        draw.text((sx1 - 132 + (106 - pw) // 2, ry + 24), pill, fill="#FFFFFF", font=_font(10.5, bold=True))
        ry += 68

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Main Proof Generator
# ---------------------------------------------------------------------------

def main() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="apfa_pr6_mail_proofs_"))
    data_dir = tmp_dir / "data"
    raw_shots_dir = tmp_dir / "shots"
    raw_shots_dir.mkdir(parents=True, exist_ok=True)
    vid_dir = tmp_dir / "raw_videos"
    vid_dir.mkdir(parents=True, exist_ok=True)

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    resend_server = MockResendServer(expected_api_key=EXPECTED_RESEND_KEY).start()
    rust_server = MailRustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
        extra_env={
            "MAIL_PROVIDER": "resend",
            "RESEND_API_KEY": EXPECTED_RESEND_KEY,
            "RESEND_API_BASE_URL": resend_server.base_url,
            "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
            "MAIL_FROM": EXPECTED_MAIL_FROM,
            "MAIL_REPLY_TO": EXPECTED_REPLY_TO,
        },
    ).start()

    shots: dict[str, Path] = {}
    storyboard_frames: list[tuple[str, str, str, Path]] = []

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # ------------------------------------------------------------------
            # Recorded Context 1 (Alice, 1280x800): Clean Landing -> Sign-in -> Mail Settings
            # + Test Email -> Create Circle -> Send Email Invite -> Setup -> Reminder -> Edit Claimed Wish
            # ------------------------------------------------------------------
            vid_alice_dir = vid_dir / "alice"
            vid_bob_dir = vid_dir / "bob"
            vid_email_dir = vid_dir / "emails"
            for d in (vid_alice_dir, vid_bob_dir, vid_email_dir):
                d.mkdir(parents=True, exist_ok=True)

            ctx_alice = create_context(browser, {"width": 1280, "height": 800}, record_video_dir=vid_alice_dir)
            page_alice = ctx_alice.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-proof")
            alice_t0 = time.monotonic()

            # Scene 1: Clean Auth Landing Page (Fly.io UI removed) + live /api/deploy/fly-info Resend status check
            page_alice.goto(rust_server.base_url, wait_until="networkidle")
            page_alice.wait_for_selector("#btn-google-signin", state="visible", timeout=10000)
            assert page_alice.locator("#btn-deploy-fly").count() == 0
            assert page_alice.locator("#modal-deploy-fly").count() == 0
            fly_info_resp = page_alice.request.get(f"{rust_server.base_url}/api/deploy/fly-info")
            assert fly_info_resp.status == 200 and fly_info_resp.json().get("mail_configured") is True
            seg1_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.wait_for_timeout(1200)

            f1 = raw_shots_dir / "frame1_deploy_resend.png"
            page_alice.screenshot(path=str(f1), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 1",
                    "Clean Landing · Resend Mail Ready",
                    "Clean guest landing (Fly.io UI removed) · /api/deploy/fly-info mail_configured=true",
                    f1,
                )
            )
            page_alice.wait_for_timeout(400)
            seg1_end = time.monotonic() - alice_t0

            # Alice signs in via Google OAuth2 (cut OAuth boilerplate from final reel for crisp pacing)
            sign_in_via_google_oauth(page_alice, rust_server.base_url, "alice", "Alice Rivera")
            rust_server.use_immediate_mail(page_alice)
            page_alice.wait_for_selector("#mail-status-dot.mail-status-dot--on", state="attached", timeout=10000)

            # Scene 2: Alice opens Email & Notifications modal -> sends Test Email (re_mock_0001)
            seg2_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.wait_for_timeout(450)
            page_alice.click("#btn-mail-settings")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
            page_alice.wait_for_timeout(700)
            page_alice.click("#btn-send-test-email")
            page_alice.wait_for_selector("#mail-test-result:not([hidden])", state="visible", timeout=10000)
            page_alice.locator('#mail-activity-list .mail-activity-item:has-text("Test Email")').wait_for(
                state="visible", timeout=10000
            )
            page_alice.wait_for_timeout(1200)

            f2 = raw_shots_dir / "frame2_alice_mail_settings.png"
            page_alice.screenshot(path=str(f2), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 2",
                    "Email & Notifications · Live Test Email",
                    "Resend Connected pill, re_mock_0001 delivered, preferences & personal activity",
                    f2,
                )
            )

            # Capture clean element crop of #modal-mail-settings for Proof Plate 1
            shots["mail_settings_modal"] = raw_shots_dir / "mail_settings_modal.png"
            _screenshot_element_clean(page_alice, "#modal-mail-settings", shots["mail_settings_modal"])

            page_alice.wait_for_timeout(500)
            page_alice.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)
            seg2_end = time.monotonic() - alice_t0

            # Alice creates Winter Holiday Circle + subgroup + Leo + Grandma Elena + wishes (off-reel setup)
            winter_id, winter_invite = _create_circle(
                page_alice,
                "Winter Holiday Circle",
                "Warm family & friends holiday gift exchange",
                first_circle=True,
            )
            kettle_id = _fetch_and_add_present(
                page_alice,
                store_server.product_url("ceramic-pour-over"),
                "Handcrafted Ceramic Pour-Over Coffee Set",
            )
            throw_id = _fetch_and_add_present(
                page_alice,
                store_server.product_url("merino-throw-blanket"),
                "Woven Merino Wool Throw Blanket",
            )

            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
            page_alice.click("#btn-new-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
            page_alice.fill("#input-subgroup-name", "The Rivera Family")
            page_alice.fill("#input-subgroup-desc", "Alice & Leo Rivera")
            page_alice.click("#btn-save-subgroup")
            page_alice.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)
            rivera_card = page_alice.locator('#subgroups-grid .subgroup-card:has-text("The Rivera Family")')
            rivera_card.wait_for(state="visible", timeout=10000)
            rivera_sg_id = rivera_card.get_attribute("data-subgroup-id")
            assert rivera_sg_id

            page_alice.locator(
                '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
            ).select_option(rivera_sg_id)
            page_alice.locator(
                '#subgroups-grid .subgroup-card:has-text("The Rivera Family") .member-chip:has-text("Alice Rivera")'
            ).wait_for(state="visible", timeout=10000)

            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Leo Rivera")
            page_alice.fill("#input-person-notes", "Age 6 · loves wooden trains")
            page_alice.select_option("#select-person-subgroup", rivera_sg_id)
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
            leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
            leo_row.wait_for(state="visible", timeout=10000)
            leo_row.locator('[data-action="add-for-target"]').click()
            _fetch_and_submit_target_present(
                page_alice, store_server.product_url("wooden-train-set"), "Nordic Beechwood Train Set"
            )
            rivera_card.locator('[data-action="add-for-target"]').click()
            _fetch_and_submit_target_present(
                page_alice, store_server.product_url("board-game-bundle"), "Fireside Family Board Game Trio"
            )

            # Add Grandma Elena (non-login contact with email) so quick-pick chip appears in Invite modal!
            page_alice.click("#btn-add-managed-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
            page_alice.fill("#input-person-name", "Grandma Elena")
            page_alice.fill("#input-person-email", "elena@example.com")
            page_alice.fill("#input-person-notes", "Prefers email invites")
            page_alice.click("#btn-save-person")
            page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
            page_alice.locator('#people-list .person-row:has-text("Grandma Elena")').wait_for(
                state="visible", timeout=10000
            )

            # Scene 3a (Alice): Open Email Invite modal (showing Grandma Elena quick-pick chip) -> invite Bob!
            page_alice.evaluate("() => window.scrollTo({ top: 0, behavior: 'instant' })")
            seg3a_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.wait_for_timeout(400)
            page_alice.click("#btn-email-invite")
            page_alice.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
            page_alice.locator("#input-invite-email").type("bob.chen@example.com", delay=30)
            page_alice.locator("#input-invite-recipient-name").type("Bob Chen", delay=30)
            page_alice.locator("#input-invite-note").type("Can't wait to celebrate!", delay=25)
            page_alice.wait_for_timeout(600)

            shots["email_invite_modal"] = raw_shots_dir / "email_invite_modal.png"
            _screenshot_element_clean(page_alice, "#modal-email-invite", shots["email_invite_modal"])

            page_alice.click("#btn-submit-email-invite")
            page_alice.wait_for_selector("#modal-email-invite[open]", state="hidden", timeout=10000)
            page_alice.wait_for_timeout(700)
            seg3a_end = time.monotonic() - alice_t0

            invite_msg = resend_server.wait_for_message(
                lambda m: m["event"] == "circle_invite" and m["to"] == ["bob.chen@example.com"],
                description="Bob circle_invite email",
            )
            deep_link_match = re.search(r'href="(https?://[^"]+/\?invite=[A-Za-z0-9_-]+)"', invite_msg["html"])
            assert deep_link_match
            bob_deep_link = deep_link_match.group(1)

            # Scene 3b (Bob, 1280x800): Opens exact /?invite= deep-link -> sees banner -> OAuth -> auto-filled Join modal -> joins!
            ctx_bob = create_context(browser, {"width": 1280, "height": 800}, record_video_dir=vid_bob_dir)
            page_bob = ctx_bob.new_page()
            err_bob = PageErrorTracker(page_bob, "bob-proof")
            bob_t0 = time.monotonic()

            page_bob.goto(bob_deep_link, wait_until="networkidle")
            page_bob.wait_for_selector("#auth-invite-banner:not([hidden])", state="visible", timeout=10000)
            seg3b_start = max(0.0, time.monotonic() - bob_t0 - 0.1)
            page_bob.wait_for_timeout(1200)
            page_bob.click("#btn-google-signin")
            page_bob.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
            page_bob.wait_for_timeout(500)
            page_bob.click('[data-testid="oauth-user-bob"]')
            page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
            page_bob.wait_for_timeout(1100)

            f3 = raw_shots_dir / "frame3_bob_deeplink_join.png"
            page_bob.screenshot(path=str(f3), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 3",
                    "Bob Chen · /?invite= Auto-Filled Join",
                    "Clicked email CTA -> landing invite banner -> OAuth -> auto-populated join modal",
                    f3,
                )
            )
            page_bob.click("#btn-submit-join")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_bob.wait_for_timeout(800)
            seg3b_end = time.monotonic() - bob_t0
            rust_server.use_immediate_mail(page_bob)

            # Carol joins (0 wishes) in an unrecorded context so Organizer Reminder targets Carol cleanly!
            ctx_carol = create_context(browser, {"width": 1280, "height": 800})
            page_carol = ctx_carol.new_page()
            sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
            rust_server.use_immediate_mail(page_carol)
            page_carol.click("#btn-empty-join-group")
            page_carol.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
            page_carol.fill("#input-invite-code", winter_invite)
            page_carol.click("#btn-submit-join")
            page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            # Bob adds a wish so Alice & Bob have wishes while Carol has 0 wishes
            _fetch_and_add_present(
                page_bob,
                store_server.product_url("mechanical-keyboard"),
                "Walnut Mechanical Keyboard — Tactile",
            )

            # Check Bob's non-organizer 403 guard for audit metrics
            bob_rem_403 = page_bob.request.post(
                f"{rust_server.base_url}/api/groups/{winter_id}/mail/reminder",
                headers={"X-Requested-With": "fetch", "Content-Type": "application/json"},
                data=json.dumps({"scope": "zero_wishes"}),
            ).status
            assert bob_rem_403 == 403

            # Scene 4 (Alice): Organizer Wishlist Reminder (zero_wishes -> Carol)
            page_alice.reload(wait_until="networkidle")
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#btn-email-reminder", state="visible", timeout=10000)
            seg4_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.wait_for_timeout(450)
            page_alice.click("#btn-email-reminder")
            page_alice.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
            page_alice.select_option("#select-reminder-scope", "zero_wishes")
            page_alice.locator("#input-reminder-note").type("Please add 2–3 gift ideas before Sunday!", delay=22)
            page_alice.wait_for_timeout(800)

            f4 = raw_shots_dir / "frame4_organizer_reminder.png"
            page_alice.screenshot(path=str(f4), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 4",
                    "Organizer Wishlist Reminder (Zero-Wishes)",
                    "Surprise Shield callout; targets Carol Patel only (403 blocked for non-organizers)",
                    f4,
                )
            )
            shots["email_reminder_modal"] = raw_shots_dir / "email_reminder_modal.png"
            _screenshot_element_clean(page_alice, "#modal-email-reminder", shots["email_reminder_modal"])

            page_alice.click("#btn-submit-email-reminder")
            page_alice.wait_for_selector("#modal-email-reminder[open]", state="hidden", timeout=10000)
            page_alice.wait_for_timeout(700)
            seg4_end = time.monotonic() - alice_t0

            carol_reminder = resend_server.wait_for_message(
                lambda m: m["event"] == "wishlist_reminder" and m["to"] == ["carol.patel@example.com"],
                description="Carol wishlist_reminder",
            )

            # Bob claims Alice's kettle (€68), throw (€95) & Leo's train (€42.50) + sets €200 budget (off-reel)
            page_bob.reload(wait_until="networkidle")
            page_bob.click("#tab-others-wishlists")
            page_bob.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
            for title in (
                "Handcrafted Ceramic Pour-Over Coffee Set",
                "Woven Merino Wool Throw Blanket",
                "Nordic Beechwood Train Set",
                "Fireside Family Board Game Trio",
            ):
                card = page_bob.locator(f'#others-wishlists-container .present-card:has-text("{title}")')
                card.wait_for(state="visible", timeout=10000)
                card.locator('[data-action="claim"]').click()
                card.locator('.status-badge:has-text("You\'re buying this")').wait_for(state="visible", timeout=10000)

            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
            page_bob.fill("#input-total-budget", "200.00")
            page_bob.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
            page_bob.click("#btn-save-budgets")
            page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

            # Scene 5a (Bob): Clicks Email My Shopping List on Shopping & Budgets
            page_bob.evaluate("() => window.scrollTo({ top: 0, behavior: 'instant' })")
            seg5a_start = max(0.0, time.monotonic() - bob_t0 - 0.1)
            page_bob.wait_for_timeout(600)
            page_bob.click("#btn-email-shopping-list")
            shopping_msg = resend_server.wait_for_message(
                lambda m: m["event"] == "shopping_list_summary" and m["to"] == ["bob.chen@example.com"],
                description="Bob shopping_list_summary",
            )
            page_bob.wait_for_timeout(1100)
            seg5a_end = time.monotonic() - bob_t0

            # Scene 6a (Alice): Edits claimed Kettle (€68 -> €72) -> triggers Bob's buyer-only alert!
            page_alice.click("#tab-my-wishlist")
            page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)
            kettle_card = page_alice.locator(f'#my-wishlist-grid .present-card[data-present-id="{kettle_id}"]')
            seg6a_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            kettle_card.locator('[data-action="edit-present"]').click()
            page_alice.wait_for_selector("#modal-edit-present[open]", state="visible", timeout=10000)
            page_alice.fill("#input-edit-price", "72.00")
            page_alice.fill(
                "#edit-present-description",
                "Matte cream ceramic pour-over kettle with walnut handle — gift receipt appreciated!",
            )
            page_alice.wait_for_timeout(600)
            page_alice.click("#btn-save-present")
            page_alice.wait_for_selector("#modal-edit-present[open]", state="hidden", timeout=10000)
            page_alice.wait_for_timeout(600)
            seg6a_end = time.monotonic() - alice_t0

            edited_msg = resend_server.wait_for_message(
                lambda m: m["event"] == "claimed_wish_edited" and m["to"] == ["bob.chen@example.com"],
                description="Bob claimed_wish_edited",
            )

            # Also execute unclaim Rivera Family's shared Board Game Trio (Carol gets claim_released, Alice in Rivera Family gets 0)
            # and delete Alice's throw (Bob gets claimed_wish_removed, Alice gets 0) for Plate 2 completeness!
            page_bob.locator(
                '#my-buying-list .buying-item:has-text("Fireside Family Board Game Trio") [data-action="unclaim"]'
            ).click()
            page_bob.locator('#my-buying-list .buying-item:has-text("Fireside Family Board Game Trio")').wait_for(
                state="detached", timeout=10000
            )
            carol_released = resend_server.wait_for_message(
                lambda m: m["event"] == "claim_released" and m["to"] == ["carol.patel@example.com"],
                description="Carol claim_released",
            )

            throw_card = page_alice.locator(f'#my-wishlist-grid .present-card[data-present-id="{throw_id}"]')
            throw_card.locator('[data-action="delete-present"]').click()
            page_alice.wait_for_selector("#modal-confirm-delete[open]", state="visible", timeout=10000)
            page_alice.click("#btn-confirm-delete")
            page_alice.wait_for_selector("#modal-confirm-delete[open]", state="hidden", timeout=10000)
            removed_msg = resend_server.wait_for_message(
                lambda m: m["event"] == "claimed_wish_removed" and m["to"] == ["bob.chen@example.com"],
                description="Bob claimed_wish_removed",
            )

            # Scene 5b (Mock Resend Live HTML Email Viewer, 1280x800): Render ACTUAL captured HTML emails!
            ctx_email_vid = create_context(browser, {"width": 1280, "height": 800}, record_video_dir=vid_email_dir)
            page_email_vid = ctx_email_vid.new_page()
            em_t0 = time.monotonic()

            page_email_vid.goto(resend_server.render_url(invite_msg["id"]), wait_until="networkidle")
            seg_em_start = max(0.0, time.monotonic() - em_t0 - 0.1)
            page_email_vid.wait_for_timeout(1600)

            page_email_vid.goto(resend_server.render_url(shopping_msg["id"]), wait_until="networkidle")
            page_email_vid.wait_for_timeout(1200)
            f5 = raw_shots_dir / "frame5_rendered_shopping_email.png"
            page_email_vid.screenshot(path=str(f5), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 5",
                    "Live HTML Email · Shopping List & Budget",
                    "Actual Resend POST /emails HTML rendered in Chromium (items + €200 plan)",
                    f5,
                )
            )
            page_email_vid.wait_for_timeout(800)

            page_email_vid.goto(resend_server.render_url(edited_msg["id"]), wait_until="networkidle")
            page_email_vid.wait_for_timeout(1500)
            seg_em_end = time.monotonic() - em_t0

            # Capture dedicated email-client width (680px) crisp renders of all 3 HTML emails for Proof Plate 2!
            ctx_email_shots = create_context(browser, {"width": 680, "height": 820})
            page_email_shot = ctx_email_shots.new_page()
            for shot_key, msg_obj in (
                ("email_render_invite", invite_msg),
                ("email_render_shopping", shopping_msg),
                ("email_render_edited", edited_msg),
            ):
                page_email_shot.goto(resend_server.render_url(msg_obj["id"]), wait_until="networkidle")
                page_email_shot.wait_for_timeout(120)
                shots[shot_key] = raw_shots_dir / f"{shot_key}.png"
                page_email_shot.screenshot(path=str(shots[shot_key]), full_page=True)
            ctx_email_shots.close()

            # Scene 6b (Bob): Opens Mail Settings -> Personal Activity shows Claimed Wish Updated & Removed!
            seg6b_start = max(0.0, time.monotonic() - bob_t0 - 0.1)
            page_bob.click("#btn-mail-settings")
            page_bob.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
            page_bob.locator('#mail-activity-list .mail-activity-item:has-text("Claimed Wish Updated")').wait_for(
                state="visible", timeout=10000
            )
            page_bob.locator("#mail-activity-list").scroll_into_view_if_needed()
            page_bob.wait_for_timeout(1400)

            f6 = raw_shots_dir / "frame6_bob_buyer_alert_activity.png"
            page_bob.screenshot(path=str(f6), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 6",
                    "Surprise Shield · Bob's Private Activity",
                    "Bob sees Claimed Wish Updated & Removed; Alice's log has 0 buyer records",
                    f6,
                )
            )
            page_bob.wait_for_timeout(600)
            page_bob.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
            seg6b_end = time.monotonic() - bob_t0

            # Scene 6c (Alice): Opens Mail Settings -> Personal Activity shows ZERO buyer/claim trace!
            seg6c_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.click("#btn-mail-settings")
            page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
            page_alice.locator("#mail-activity-list").scroll_into_view_if_needed()
            page_alice.wait_for_timeout(1600)
            page_alice.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
            seg6c_end = time.monotonic() - alice_t0

            # Capture Audit Metrics (WCAG Contrast, Fitts, Mobile 390px Screenshot, Surprise Shield API checks)
            ctx_audit = create_context(browser, {"width": 1440, "height": 900})
            alice_state = tmp_dir / "alice_state.json"
            ctx_alice.storage_state(path=str(alice_state))
            ctx_audit.close()

            ctx_audit = browser.new_context(
                viewport={"width": 1440, "height": 900},
                device_scale_factor=1,
                storage_state=str(alice_state),
            )
            page_audit = ctx_audit.new_page()
            page_audit.goto(rust_server.base_url, wait_until="networkidle")
            page_audit.wait_for_selector("#workspace-view", state="visible", timeout=10000)

            overflow_checks: list[dict[str, Any]] = []
            assert_no_horizontal_overflow(page_audit, "desktop-1440-workspace")
            overflow_checks.append({"view": "Desktop 1440×900 Workspace", "overflow_px": 0})
            h_mail_d = measure_height(page_audit, "#btn-mail-settings")
            h_inv_btn_d = measure_height(page_audit, "#btn-email-invite")

            page_audit.click("#btn-mail-settings")
            page_audit.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_audit, "desktop-1440-mail-settings")
            overflow_checks.append({"view": "Desktop 1440×900 Mail Settings Modal", "overflow_px": 0})
            h_test_d = measure_height(page_audit, "#btn-send-test-email")
            h_save_d = measure_height(page_audit, "#btn-save-mail-prefs")
            contrast_checks = [
                measure_contrast(page_audit, "#mail-provider-pill", "Resend Connected Pill"),
                measure_contrast(page_audit, "#mail-provider-detail", "Resend Sender Detail"),
                measure_contrast(page_audit, "#btn-send-test-email", "Send Test Email Button"),
                measure_contrast(page_audit, "#btn-save-mail-prefs", "Save Preferences Primary CTA"),
                measure_contrast(page_audit, "#modal-mail-settings .delete-group-shield-note__text", "Surprise Shield Notice"),
            ]

            # Mobile 390x844 screenshot + Fitts + overflow check
            page_audit.set_viewport_size({"width": 390, "height": 844})
            page_audit.wait_for_timeout(180)
            assert_no_horizontal_overflow(page_audit, "mobile-390-mail-settings")
            overflow_checks.append({"view": "Mobile 390×844 Mail Settings Modal", "overflow_px": 0})
            h_test_m = measure_height(page_audit, "#btn-send-test-email")
            h_save_m = measure_height(page_audit, "#btn-save-mail-prefs")
            shots["mobile_mail_settings_390"] = raw_shots_dir / "mobile_mail_settings_390.png"
            take_clean_screenshot(page_audit, shots["mobile_mail_settings_390"], full_page=False, scroll_top=False)
            page_audit.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
            page_audit.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)
            h_mail_m = measure_height(page_audit, "#btn-mail-settings")
            h_inv_btn_m = measure_height(page_audit, "#btn-email-invite")

            page_audit.set_viewport_size({"width": 1440, "height": 900})
            page_audit.wait_for_timeout(150)

            page_audit.click("#btn-email-invite")
            page_audit.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
            h_inv_sub_d = measure_height(page_audit, "#btn-submit-email-invite")
            contrast_checks.append(measure_contrast(page_audit, "#btn-submit-email-invite", "Send Invite Email CTA"))
            page_audit.set_viewport_size({"width": 390, "height": 844})
            page_audit.wait_for_timeout(150)
            assert_no_horizontal_overflow(page_audit, "mobile-390-email-invite")
            overflow_checks.append({"view": "Mobile 390×844 Email Invite Modal", "overflow_px": 0})
            h_inv_sub_m = measure_height(page_audit, "#btn-submit-email-invite")
            page_audit.click('#modal-email-invite [data-close-modal="modal-email-invite"]')

            page_audit.set_viewport_size({"width": 1440, "height": 900})
            page_audit.click("#tab-people-families")
            page_audit.wait_for_selector("#btn-email-reminder", state="visible", timeout=10000)
            page_audit.click("#btn-email-reminder")
            page_audit.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
            h_rem_sub_d = measure_height(page_audit, "#btn-submit-email-reminder")
            contrast_checks.append(measure_contrast(page_audit, "#btn-submit-email-reminder", "Send Reminder CTA"))
            page_audit.set_viewport_size({"width": 390, "height": 844})
            page_audit.wait_for_timeout(150)
            assert_no_horizontal_overflow(page_audit, "mobile-390-email-reminder")
            overflow_checks.append({"view": "Mobile 390×844 Reminder Modal", "overflow_px": 0})
            h_rem_sub_m = measure_height(page_audit, "#btn-submit-email-reminder")
            page_audit.click('#modal-email-reminder [data-close-modal="modal-email-reminder"]')

            page_audit.click("#tab-my-buying")
            page_audit.wait_for_selector("#btn-email-shopping-list", state="visible", timeout=10000)
            assert_no_horizontal_overflow(page_audit, "mobile-390-shopping-budgets")
            overflow_checks.append({"view": "Mobile 390×844 Shopping & Budgets", "overflow_px": 0})
            h_shop_m = measure_height(page_audit, "#btn-email-shopping-list")
            page_audit.set_viewport_size({"width": 1440, "height": 900})
            page_audit.wait_for_timeout(150)
            h_shop_d = measure_height(page_audit, "#btn-email-shopping-list")
            contrast_checks.append(measure_contrast(page_audit, "#btn-email-shopping-list", "Email Shopping List Button"))

            for cc in contrast_checks:
                assert cc["wcag_pass"], f"WCAG contrast failure: {cc}"

            fitts_targets = [
                {"label": "Header Mail Trigger (#btn-mail-settings)", "desktop_px": h_mail_d, "mobile_px": h_mail_m},
                {"label": "Send Test Email (#btn-send-test-email)", "desktop_px": h_test_d, "mobile_px": h_test_m},
                {"label": "Save Preferences CTA (#btn-save-mail-prefs)", "desktop_px": h_save_d, "mobile_px": h_save_m},
                {"label": "Circle Email Invite (#btn-email-invite)", "desktop_px": h_inv_btn_d, "mobile_px": h_inv_btn_m},
                {"label": "Send Invite CTA (#btn-submit-email-invite)", "desktop_px": h_inv_sub_d, "mobile_px": h_inv_sub_m},
                {"label": "Send Reminder CTA (#btn-submit-email-reminder)", "desktop_px": h_rem_sub_d, "mobile_px": h_rem_sub_m},
                {"label": "Email Shopping List (#btn-email-shopping-list)", "desktop_px": h_shop_d, "mobile_px": h_shop_m},
            ]
            for ft in fitts_targets:
                assert ft["desktop_px"] >= 44.0 and ft["mobile_px"] >= 44.0, f"Fitts violation: {ft}"

            # Surprise Shield API checks for Plate 2
            alice_act = page_alice.request.get(f"{rust_server.base_url}/api/mail/activity?limit=50").json()["activity"]
            bob_act = page_bob.request.get(f"{rust_server.base_url}/api/mail/activity?limit=50").json()["activity"]
            alice_wl = page_alice.request.get(f"{rust_server.base_url}/api/groups/{winter_id}/my-wishlist").json()
            wl_text_keys = [
                k for item in alice_wl.get("presents", []) for k in item.keys()
                if any(f in k.lower() for f in ("claim", "buyer", "purchas"))
            ]
            assert len(wl_text_keys) == 0

            secret_events = {"claimed_wish_edited", "claimed_wish_removed", "claim_released", "shopping_list_summary"}
            all_msgs = resend_server.get_messages()
            alice_secret_emails = [
                m for m in all_msgs if m["to"] == ["alice.rivera@example.com"] and m["event"] in secret_events
            ]
            alice_leaked_logs = [r for r in alice_act if r["event_kind"] in secret_events]
            assert len(alice_secret_emails) == 0 and len(alice_leaked_logs) == 0

            err_alice.assert_clean()
            err_bob.assert_clean()

            alice_webm = Path(page_alice.video.path())
            bob_webm = Path(page_bob.video.path())
            email_webm = Path(page_email_vid.video.path())

            ctx_audit.close()
            ctx_carol.close()
            ctx_email_vid.close()
            ctx_bob.close()
            ctx_alice.close()
            browser.close()

            # Splice seamless 1280x800 HD video (MP4 + WebM)
            out_mp4 = PROOFS_DIR / "demo_third_party_mail.mp4"
            out_webm = PROOFS_DIR / "demo_third_party_mail.webm"
            _splice_and_encode_walkthrough(
                [
                    (alice_webm, seg1_start, seg1_end),
                    (alice_webm, seg2_start, seg2_end),
                    (alice_webm, seg3a_start, seg3a_end),
                    (bob_webm, seg3b_start, seg3b_end),
                    (alice_webm, seg4_start, seg4_end),
                    (bob_webm, seg5a_start, seg5a_end),
                    (alice_webm, seg6a_start, seg6a_end),
                    (email_webm, seg_em_start, seg_em_end),
                    (bob_webm, seg6b_start, seg6b_end),
                    (alice_webm, seg6c_start, seg6c_end),
                ],
                out_mp4,
                out_webm,
            )

            # Build machine-readable audit JSON (one crisp line per distinct showcase event kind)
            seen_events: set[str] = set()
            delivery_lines: list[str] = []
            for m in all_msgs:
                ev = m["event"]
                if ev in (
                    "test_email",
                    "circle_invite",
                    "member_joined",
                    "wishlist_reminder",
                    "shopping_list_summary",
                    "claimed_wish_edited",
                    "claim_released",
                    "claimed_wish_removed",
                ) and ev not in seen_events:
                    seen_events.add(ev)
                    delivery_lines.append(f"{m['id']}  {ev:<21} -> {m['to'][0]}")
            audit = {
                "contrast_checks": contrast_checks,
                "fitts_targets": fitts_targets,
                "overflow_checks": overflow_checks,
                "resend_summary": {
                    "total_deliveries": len(all_msgs),
                    "auth_failures": len(resend_server.state.snapshot_auth_failures()),
                    "sample_envelope": {
                        "id": invite_msg["id"],
                        "endpoint": "/emails",
                        "idempotency_key": invite_msg["idempotency_key"],
                        "user_agent": invite_msg["user_agent"],
                        "from": invite_msg["from"],
                        "to": invite_msg["to"],
                        "reply_to": invite_msg["reply_to"],
                        "subject": invite_msg["subject"],
                        "tags": invite_msg["tags"],
                        "html_bytes": len(invite_msg["html"].encode("utf-8")),
                        "text_bytes": len(invite_msg["text"].encode("utf-8")),
                    },
                    "delivery_lines": delivery_lines,
                },
                "surprise_shield": {
                    "bob_edited_id": edited_msg["id"],
                    "bob_removed_id": removed_msg["id"],
                    "bob_shopping_id": shopping_msg["id"],
                    "carol_released_id": carol_released["id"],
                    "carol_reminder_id": carol_reminder["id"],
                    "bob_reminder_403_status": bob_rem_403,
                    "alice_secret_emails": len(alice_secret_emails),
                    "alice_leaked_logs": len(alice_leaked_logs),
                    "alice_wishlist_leaked_keys": len(wl_text_keys),
                    "bob_activity_events": sorted({r["event_kind"] for r in bob_act}),
                    "alice_activity_events": sorted({r["event_kind"] for r in alice_act}),
                },
                "artifacts": {
                    "video_mp4": str(out_mp4),
                    "video_webm": str(out_webm),
                    "storyboard_png": str(PROOFS_DIR / "pr6_mail_storyboard.png"),
                    "proof_1_png": str(PROOFS_DIR / "pr6_proof_1_mail_settings_and_actions.png"),
                    "proof_2_png": str(PROOFS_DIR / "pr6_proof_2_rendered_emails_and_surprise_shield.png"),
                },
            }

            build_storyboard_3x2(storyboard_frames, PROOFS_DIR / "pr6_mail_storyboard.png")
            build_pr6_proof_1(shots, audit, PROOFS_DIR / "pr6_proof_1_mail_settings_and_actions.png")
            build_pr6_proof_2(shots, audit, PROOFS_DIR / "pr6_proof_2_rendered_emails_and_surprise_shield.png")

            audit_path = PROOFS_DIR / "pr6_mail_audit_report.json"
            audit_path.write_text(json.dumps(audit, indent=2), encoding="utf-8")

            print("Generated PR #6 Third-Party Email (Resend) Visual Evidence:")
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
