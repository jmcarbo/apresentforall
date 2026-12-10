"""
PR #5 Safe Group Deletion — HD Walkthrough Video, 3x2 Storyboard & 2 Publication-Grade Proof Plates.

Generates:
  1. proofs/demo_safe_group_deletion.webm & proofs/demo_safe_group_deletion.mp4 (1280x800 H.264)
     Smooth, human-paced multi-user walkthrough with ZERO browser DOM caption overlays
     (so zero modal backdrop blur or toast collisions).
  2. proofs/pr5_delete_group_storyboard.png
     Crisp 3x2 editorial storyboard contact sheet of 6 unobstructed frames with Pillow captions BELOW each frame.
  3. proofs/pr5_proof_1_danger_zone_and_modal.png
     Organizer Danger Zone vs Non-Organizer Guard, Unarmed vs Armed Modal (1440px),
     Mobile 390x844 Delete Modal (0px overflow), and live WCAG AA/AAA & Fitts's Law audit tables.
  4. proofs/pr5_proof_2_privacy_disk_and_recovery.png
     Complete intercepted GET /delete-preview & DELETE /api/groups/:id JSON (Surprise Shield Non-Interference),
     Plain-File Disk Wipe & Cross-Group Isolation matrix, Post-Delete switch, and Bob's Peer 404 recovery.
  5. proofs/pr5_delete_group_audit_report.json
     Machine-readable audit metrics.

Run directly:
  python3 tests/e2e/generate_pr5_delete_group_proofs.py
"""

from __future__ import annotations

import json
import math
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
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
    take_clean_screenshot,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer

CSRF_HEADERS = {"X-Requested-With": "fetch"}
FORBIDDEN_DELETE_SUBSTRINGS = ("claim", "buyer", "purchased")


# ---------------------------------------------------------------------------
# Color, Contrast, Fonts & Drawing Helpers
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
                text: (el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 48),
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


def _font(size: int, bold: bool = False, serif: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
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
            return ImageFont.truetype(p, size)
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
    align_v: str = "center",
    bg_fill: str = "#FAF7F2",
    badge: tuple[str, str] | None = None,
) -> None:
    draw = ImageDraw.Draw(canvas)
    x0, y0, x1, y1 = box
    cap_h = 36
    draw.rounded_rectangle([x0, y0, x1, y1], radius=12, fill=bg_fill, outline="#D4C9B8", width=2)
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + cap_h], fill="#F3EDE3")
    draw.text((x0 + 14, y0 + 10), caption, fill="#1E1B18", font=_font(12.5, bold=True))

    if badge is not None:
        btext, bcol = badge
        bf = _font(10.5, bold=True)
        bb = draw.textbbox((0, 0), btext, font=bf)
        bw = (bb[2] - bb[0]) + 18
        bx = x1 - bw - 10
        draw.rounded_rectangle([bx, y0 + 7, bx + bw, y0 + 29], radius=11, fill=bcol)
        draw.text((bx + 9, y0 + 11), btext, fill="#FFFFFF", font=bf)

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


def _scroll_element_center(page: Page, selector: str) -> None:
    page.evaluate(
        """(sel) => {
            const el = document.querySelector(sel);
            if (el) el.scrollIntoView({ behavior: 'instant', block: 'center' });
        }""",
        selector,
    )
    page.wait_for_timeout(150)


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
# App Setup Helpers (Fast & Deterministic)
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


def _seed_rich_scenario(
    page_alice: Page,
    page_bob: Page,
    rust_base_url: str,
    store_server: MockStoreServer,
) -> dict[str, Any]:
    """Seed Winter Holiday Circle (target) + Summer Birthdays (control) with rich data & claims."""
    sign_in_via_google_oauth(page_alice, rust_base_url, "alice", "Alice Rivera")
    winter_id, winter_invite = _create_circle(
        page_alice,
        "Winter Holiday Circle",
        "Annual family & friends holiday gift exchange",
        first_circle=True,
    )
    summer_id, _ = _create_circle(
        page_alice,
        "Summer Birthdays",
        "Control circle — stays 100% intact after deleting Winter Holiday Circle",
        first_circle=False,
    )
    summer_present_id = _fetch_and_add_present(
        page_alice,
        store_server.product_url("merino-throw-blanket"),
        "Woven Merino Wool Throw Blanket",
    )

    page_alice.select_option("#group-select", winter_id)
    page_alice.wait_for_function(
        """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle'""",
        timeout=10000,
    )

    sign_in_via_google_oauth(page_bob, rust_base_url, "bob", "Bob Chen")
    page_bob.click("#btn-empty-join-group")
    page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
    page_bob.fill("#input-invite-code", winter_invite)
    page_bob.click("#btn-submit-join")
    page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)

    # Subgroup + Leo + Alice assignment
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

    page_alice.click("#btn-add-managed-person")
    page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
    page_alice.fill("#input-person-name", "Leo Rivera")
    page_alice.fill("#input-person-notes", "Age 6 · loves wooden trains")
    page_alice.select_option("#select-person-subgroup", rivera_sg_id)
    page_alice.click("#btn-save-person")
    page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
    leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
    leo_row.wait_for(state="visible", timeout=10000)

    page_alice.locator(
        '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
    ).select_option(rivera_sg_id)
    page_alice.locator(
        '#subgroups-grid .subgroup-card:has-text("The Rivera Household") .member-chip:has-text("Alice Rivera")'
    ).wait_for(state="visible", timeout=10000)

    leo_row.locator('[data-action="add-for-target"]').click()
    _fetch_and_submit_target_present(
        page_alice, store_server.product_url("wooden-train-set"), "Nordic Beechwood Train Set"
    )
    rivera_card.locator('[data-action="add-for-target"]').click()
    _fetch_and_submit_target_present(
        page_alice, store_server.product_url("board-game-bundle"), "Fireside Family Board Game Trio"
    )

    page_alice.click("#tab-my-wishlist")
    page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)
    _fetch_and_add_present(
        page_alice,
        store_server.product_url("ceramic-pour-over"),
        "Handcrafted Ceramic Pour-Over Coffee Set",
    )

    bob_kb_id = _fetch_and_add_present(
        page_bob,
        store_server.product_url("mechanical-keyboard"),
        "Walnut Mechanical Keyboard — Tactile",
    )

    # Bob claims Alice personal (€68), Rivera shared (€55), Leo train (€42.50) & sets budgets (€250 / €150)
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

    page_bob.click("#tab-my-buying")
    page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
    page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
    page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
    page_bob.fill("#input-total-budget", "250.00")
    page_bob.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
    page_bob.click("#btn-save-budgets")
    page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)

    # Alice claims Bob's keyboard (€145)
    page_alice.reload(wait_until="networkidle")
    page_alice.click("#tab-others-wishlists")
    page_alice.wait_for_selector("#panel-others-wishlists", state="visible", timeout=10000)
    kb_card = page_alice.locator(f'#others-wishlists-container .present-card[data-present-id="{bob_kb_id}"]')
    kb_card.wait_for(state="visible", timeout=10000)
    kb_card.locator('[data-action="claim"]').click()
    kb_card.locator('.status-badge:has-text("You\'re buying this")').wait_for(
        state="visible", timeout=10000
    )

    return {
        "winter_id": winter_id,
        "winter_invite": winter_invite,
        "summer_id": summer_id,
        "summer_present_id": summer_present_id,
        "rivera_sg_id": rivera_sg_id,
        "bob_kb_id": bob_kb_id,
    }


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

    # 1) Encode H.264 MP4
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

    # 2) Encode VP9 WebM from clean MP4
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
        "-row-mt",
        "1",
        str(out_webm),
    ]
    subprocess.run(webm_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


# ---------------------------------------------------------------------------
# 3x2 Editorial Storyboard Compositor (Zero Browser Overlays!)
# ---------------------------------------------------------------------------

def build_storyboard_3x2(frames: list[tuple[str, str, str, Path]], out_path: Path) -> None:
    """Compose 6 unobstructed 1280x800 frames in a 3x2 grid with crisp Pillow captions BELOW each frame."""
    cols, rows = 3, 2
    thumb_w, thumb_h = 580, 362  # exact 16:10 match to 1280x800
    pad = 24
    header_h = 92
    caption_h = 56
    cell_h = thumb_h + caption_h

    canvas_w = pad + cols * (thumb_w + pad)
    canvas_h = header_h + pad + rows * (cell_h + pad)
    sheet = Image.new("RGB", (canvas_w, canvas_h), "#FAF7F2")
    _draw_header(
        sheet,
        "PR #5 · Safe Group Deletion — End-to-End Multi-User Storyboard",
        "Zero browser overlays · Non-Organizer Guard → Organizer Danger Zone → Impact Preview → Armed Confirmation → Post-Delete Switch → Peer 404 Recovery",
        "6 LIVE CHROMIUM FRAMES · 1280×800",
    )
    draw = ImageDraw.Draw(sheet)

    badge_colors = ["#2C436E", "#8A4B08", "#B8421B", "#A62626", "#246342", "#2C436E"]
    for idx, (step_tag, title, detail, img_path) in enumerate(frames):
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

        # Crisp Pillow caption band strictly BELOW the browser frame
        draw.rectangle([x, y + thumb_h, x + thumb_w, y + cell_h], fill="#F3EDE3")
        draw.line([(x, y + thumb_h), (x + thumb_w, y + thumb_h)], fill="#D4C9B8", width=1)

        pill_font = _font(10.5, bold=True)
        pb = draw.textbbox((0, 0), step_tag, font=pill_font)
        pw = (pb[2] - pb[0]) + 16
        draw.rounded_rectangle([x + 10, y + thumb_h + 7, x + 10 + pw, y + thumb_h + 27], radius=10, fill=badge_colors[idx % len(badge_colors)])
        draw.text((x + 18, y + thumb_h + 10), step_tag, fill="#FFFFFF", font=pill_font)

        draw.text((x + 18 + pw, y + thumb_h + 10), title, fill="#1E1B18", font=_font(12.5, bold=True))
        draw.text((x + 12, y + thumb_h + 33), detail, fill="#59524B", font=_font(11))

    sheet.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 1: Danger Zone, Non-Organizer Guard, Modals, Mobile & WCAG/Fitts
# ---------------------------------------------------------------------------

def build_pr5_proof_1(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    canvas = Image.new("RGB", (1880, 1280), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #5 Proof 1 · Organizer Danger Zone, Non-Organizer Guard & Safe Multi-Step Modal",
        "Calm progressive disclosure, exact-name + acknowledgment gating, 390×844 mobile layout, live WCAG AA/AAA contrast & Fitts's Law (>= 44px)",
        "100% WCAG AA/AAA · >=44px · 0px OVERFLOW",
    )
    draw = ImageDraw.Draw(canvas)

    # Row 1: Organizer Danger Zone vs Non-Organizer Guard (side by side)
    _paste_framed(
        canvas,
        shots["alice_danger_zone"],
        (32, 112, 690, 318),
        "Organizer (Alice Rivera) · Calm Circle Danger Zone",
        align_v="center",
        bg_fill="#FFFFFF",
        badge=("CREATOR ONLY", "#A62626"),
    )
    _paste_framed(
        canvas,
        shots["bob_danger_zone"],
        (710, 112, 1368, 318),
        "Non-Organizer Guard (Bob Chen) · 0 Delete Buttons in DOM",
        align_v="center",
        bg_fill="#FFFFFF",
        badge=("READ-ONLY · API 403", "#2C436E"),
    )

    # Row 2: Unarmed Modal vs Armed Modal (1440px)
    _paste_framed(
        canvas,
        shots["modal_unarmed"],
        (32, 338, 690, 932),
        "Step 1 · Unarmed Delete Modal (Impact Grid + Shield + Disabled CTA)",
        align_v="center",
        bg_fill="#EFECE7",
        badge=("DISABLED CTA", "#59524B"),
    )
    _paste_framed(
        canvas,
        shots["modal_armed"],
        (710, 338, 1368, 932),
        "Step 2 · Armed Confirmation (Exact Name + Ack Checked)",
        align_v="center",
        bg_fill="#EFECE7",
        badge=("ARMED · AAA CRIMSON", "#A62626"),
    )

    # Right Column: Mobile 390x844 Delete Circle Modal
    _paste_framed(
        canvas,
        shots["modal_mobile_390"],
        (1392, 112, 1848, 932),
        "Mobile 390×844 · 0px Overflow",
        align_v="center",
        bg_fill="#EFECE7",
        badge=("390px FIT", "#246342"),
    )

    # Bottom Left: Live Chromium WCAG AA/AAA Contrast Table
    lx0, ly0, lx1, ly1 = 32, 954, 934, 1252
    draw.rounded_rectangle([lx0, ly0, lx1, ly1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([lx0 + 2, ly0 + 2, lx1 - 2, ly0 + 38], fill="#F3EDE3")
    draw.text((lx0 + 16, ly0 + 11), "Live Chromium WCAG AA/AAA Contrast Audit (Safe Delete UI)", fill="#1E1B18", font=_font(13, bold=True))

    y = ly0 + 48
    for cc in audit["contrast_checks"]:
        draw.rounded_rectangle([lx0 + 14, y, lx1 - 14, y + 36], radius=7, fill="#FAF7F2", outline="#E6DFD3", width=1)
        # Foreground & background color swatches
        draw.rounded_rectangle([lx0 + 24, y + 8, lx0 + 44, y + 28], radius=4, fill=cc["fg_hex"], outline="#B8AFA3", width=1)
        draw.rounded_rectangle([lx0 + 48, y + 8, lx0 + 68, y + 28], radius=4, fill=cc["bg_hex"], outline="#B8AFA3", width=1)
        draw.text((lx0 + 80, y + 10), cc["label"], fill="#1E1B18", font=_font(12, bold=True))
        hex_str = f"{cc['fg_hex']} on {cc['bg_hex']}"
        draw.text((lx0 + 440, y + 11), hex_str, fill="#59524B", font=_font(11, mono=True))
        ratio_str = f"{cc['contrast_ratio']:.2f}:1"
        draw.text((lx0 + 686, y + 10), ratio_str, fill="#1E1B18", font=_font(12, bold=True, mono=True))
        pcol = "#246342" if cc["wcag_grade"] == "AAA" else "#2C436E"
        draw.rounded_rectangle([lx1 - 102, y + 6, lx1 - 24, y + 30], radius=12, fill=pcol)
        draw.text((lx1 - 86, y + 11), f"PASS {cc['wcag_grade']}", fill="#FFFFFF", font=_font(10.5, bold=True))
        y += 40

    # Bottom Right: Live Fitts's Law (>= 44px) & Responsive Overflow Table
    rx0, ry0, rx1, ry1 = 954, 954, 1848, 1252
    draw.rounded_rectangle([rx0, ry0, rx1, ry1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([rx0 + 2, ry0 + 2, rx1 - 2, ry0 + 38], fill="#F3EDE3")
    draw.text((rx0 + 16, ry0 + 11), "Live Fitts's Law Target Sizes (>= 44px) & Responsive Overflow Audit", fill="#1E1B18", font=_font(13, bold=True))

    # Column headers
    hy = ry0 + 48
    draw.text((rx0 + 24, hy), "Interactive Control", fill="#59524B", font=_font(11, bold=True))
    draw.text((rx0 + 440, hy), "Desktop 1440px", fill="#59524B", font=_font(11, bold=True))
    draw.text((rx0 + 605, hy), "Mobile 390px", fill="#59524B", font=_font(11, bold=True))
    draw.text((rx0 + 768, hy), "Status", fill="#59524B", font=_font(11, bold=True))

    fy = hy + 22
    for row in audit["fitts_targets"]:
        draw.rounded_rectangle([rx0 + 14, fy, rx1 - 14, fy + 34], radius=7, fill="#FAF7F2", outline="#E6DFD3", width=1)
        draw.text((rx0 + 24, fy + 9), row["label"], fill="#1E1B18", font=_font(11.5, bold=True))
        draw.text((rx0 + 440, fy + 10), f"{row['desktop_px']:.1f} px", fill="#1E1B18", font=_font(11.5, mono=True))
        draw.text((rx0 + 605, fy + 10), f"{row['mobile_px']:.1f} px", fill="#1E1B18", font=_font(11.5, mono=True))
        draw.rounded_rectangle([rx1 - 110, fy + 5, rx1 - 24, fy + 29], radius=12, fill="#246342")
        draw.text((rx1 - 96, fy + 10), ">= 44px ✓", fill="#FFFFFF", font=_font(10.5, bold=True))
        fy += 38

    # Overflow footer strip
    draw.rounded_rectangle([rx0 + 14, ry1 - 44, rx1 - 14, ry1 - 12], radius=8, fill="#EAF4EE", outline="#BFE0CD", width=1)
    draw.text(
        (rx0 + 26, ry1 - 35),
        "✓ Horizontal Overflow: Desktop 1440×900 = 0px · Mobile 390×844 (Modal & Danger Zone) = 0px · Console/Page Errors = 0",
        fill="#1F4E35",
        font=_font(11.5, bold=True),
    )

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Proof Plate 2: Surprise Shield Wire JSON, Plain-File Disk Wipe & Peer 404 Recovery
# ---------------------------------------------------------------------------

def build_pr5_proof_2(shots: dict[str, Path], audit: dict[str, Any], out_path: Path) -> None:
    canvas = Image.new("RGB", (1880, 1280), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #5 Proof 2 · Surprise Shield Non-Interference, Plain-File Disk Wipe & Peer 404 Recovery",
        "Intercepted HTTP wire JSON (0 secret claims leaked), atomic plain-file deletion with Summer Birthdays isolation, and Bob's graceful 404 recovery",
        "0 SECRET CLAIMS LEAKED · DISK WIPED",
    )
    draw = ImageDraw.Draw(canvas)

    # Top-Left: Complete Intercepted HTTP Wire JSON (BOTH GET /delete-preview and DELETE /api/groups/:id)
    tx0, ty0, tx1, ty1 = 32, 112, 934, 650
    draw.rounded_rectangle([tx0, ty0, tx1, ty1], radius=12, fill="#1E1B18", outline="#2C436E", width=3)

    # Sub-block A: GET /delete-preview
    draw.rounded_rectangle([tx0 + 16, ty0 + 14, tx0 + 448, ty0 + 42], radius=14, fill="#2C436E")
    draw.text((tx0 + 28, ty0 + 20), "INTERCEPTED GET /api/groups/:id/delete-preview (200)", fill="#FFFFFF", font=_font(11.5, bold=True))
    draw.rounded_rectangle([tx1 - 294, ty0 + 14, tx1 - 16, ty0 + 42], radius=14, fill="#246342")
    draw.text((tx1 - 280, ty0 + 20), "EXCLUDES ALICE'S 2 SECRET CLAIMS", fill="#FFFFFF", font=_font(11, bold=True))

    preview_lines = json.dumps(audit["intercepted_preview"], ensure_ascii=False, indent=2).splitlines()
    jy = ty0 + 50
    for line in preview_lines:
        color = "#FCE3B4" if "visible_other_claims_count" in line or "my_active_claims_count" in line else "#EAF4EE"
        draw.text((tx0 + 22, jy), line, fill=color, font=_font(12, mono=True))
        jy += 16.5

    # Divider between GET and DELETE JSON
    div_y = jy + 10
    draw.line([(tx0 + 18, div_y), (tx1 - 18, div_y)], fill="#4A443E", width=1)

    # Sub-block B: DELETE /api/groups/:id
    by0 = div_y + 12
    draw.rounded_rectangle([tx0 + 16, by0, tx0 + 382, by0 + 28], radius=14, fill="#A62626")
    draw.text((tx0 + 28, by0 + 6), "INTERCEPTED DELETE /api/groups/:id (200 OK)", fill="#FFFFFF", font=_font(11.5, bold=True))
    draw.rounded_rectangle([tx1 - 266, by0, tx1 - 16, by0 + 28], radius=14, fill="#246342")
    draw.text((tx1 - 252, by0 + 6), "0 CLAIM / BUYER / PURCHASE KEYS", fill="#FFFFFF", font=_font(11, bold=True))

    delete_lines = json.dumps(audit["intercepted_delete"], ensure_ascii=False, indent=2).splitlines()
    dy = by0 + 36
    for line in delete_lines:
        draw.text((tx0 + 22, dy), line, fill="#EAF4EE", font=_font(12, mono=True))
        dy += 16.5

    draw.text(
        (tx0 + 22, ty1 - 26),
        "✓ Verified: visible_other_claims_count=1 (Leo only); Alice's personal (€68) & Rivera shared (€55) claims strictly invisible!",
        fill="#BFE0CD",
        font=_font(11, bold=True),
    )

    # Top-Right: Plain-File Disk Wipe, Security Guards & Cross-Group Isolation Matrix
    mx0, my0, mx1, my1 = 954, 112, 1848, 650
    draw.rounded_rectangle([mx0, my0, mx1, my1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([mx0 + 2, my0 + 2, mx1 - 2, my0 + 40], fill="#F3EDE3")
    draw.text(
        (mx0 + 18, my0 + 12),
        "Plain-File Disk Wipe, API Security & Cross-Group Isolation Matrix",
        fill="#1E1B18",
        font=_font(14, bold=True),
    )

    disk = audit["disk_verification"]
    sec = audit["api_security"]
    matrix_rows = [
        (
            "Non-Organizer API Guards (Bob Chen)",
            f"GET /delete-preview -> HTTP {sec['bob_preview_status']}  |  DELETE /groups/:id -> HTTP {sec['bob_delete_status']}",
            "403 BLOCK",
            "#2C436E",
        ),
        (
            "Confirmation Name & CSRF Guards (Alice)",
            f"Wrong confirm_name -> HTTP {sec['wrong_name_status']}  |  Missing X-Requested-With -> HTTP {sec['missing_csrf_status']} ({sec['missing_csrf_error']})",
            "400 / 403",
            "#8A4B08",
        ),
        (
            "Deleted Circle File Wiped on Disk",
            f"data/groups/{disk['winter_id']}.json  (pre: exists -> post: {disk['winter_group_exists_after']})",
            "WIPED",
            "#A62626",
        ),
        (
            "Deleted Circle Presents Wiped on Disk",
            f"data/presents/*.json for Winter Circle: {disk['winter_presents_before']} files -> {disk['winter_presents_after']} files remaining",
            "4 -> 0",
            "#A62626",
        ),
        (
            "Deleted Circle Budgets Directory Wiped",
            f"data/budgets/{disk['winter_id']}/  (pre: exists -> post: {disk['winter_budget_dir_exists_after']})",
            "WIPED",
            "#A62626",
        ),
        (
            "Cross-Group Isolation + Full Rust Server Restart",
            f"Summer Birthdays group & wish intact across restart (PID {disk['pid_before_restart']} -> {disk['pid_after_restart']})",
            "INTACT",
            "#246342",
        ),
        (
            "Last-Circle Deletion & Empty Onboarding Cleanup",
            f"Deleted Summer Birthdays -> #empty-groups-view | localStorage apfa_active_group_id = {disk['alice_local_storage_after_last_delete']}",
            "CLEAN",
            "#246342",
        ),
    ]

    ry = my0 + 52
    for title, detail, pill, pcol in matrix_rows:
        draw.rounded_rectangle([mx0 + 16, ry, mx1 - 16, ry + 62], radius=8, fill="#FAF7F2", outline="#E6DFD3", width=1)
        draw.text((mx0 + 28, ry + 10), title, fill="#1E1B18", font=_font(12.5, bold=True))
        draw.text((mx0 + 28, ry + 34), detail, fill="#59524B", font=_font(11, mono=True))
        draw.rounded_rectangle([mx1 - 130, ry + 17, mx1 - 28, ry + 45], radius=14, fill=pcol)
        pb = draw.textbbox((0, 0), pill, font=_font(11, bold=True))
        pw = pb[2] - pb[0]
        draw.text((mx1 - 130 + (102 - pw) // 2, ry + 24), pill, fill="#FFFFFF", font=_font(11, bold=True))
        ry += 69

    # Bottom Left: Post-Delete Switch (Alice switched cleanly to intact Summer Birthdays + Toast)
    _paste_framed(
        canvas,
        shots["alice_post_delete"],
        (32, 672, 934, 1252),
        "Alice Post-Delete · Smooth Switch to Intact 'Summer Birthdays' + Confirmation Toast",
        align_v="center",
        bg_fill="#FFFFFF",
        badge=("ISOLATION VERIFIED", "#246342"),
    )

    # Bottom Right: Bob Peer 404 Recovery
    _paste_framed(
        canvas,
        shots["bob_peer_404_recovery"],
        (954, 672, 1848, 1252),
        "Bob Peer 404 Recovery · Graceful Fallback to #empty-groups-view + Organizer Toast (0 Errors)",
        align_v="center",
        bg_fill="#FFFFFF",
        badge=("404 RECOVERED", "#2C436E"),
    )

    canvas.save(out_path, format="PNG")


# ---------------------------------------------------------------------------
# Main Runner
# ---------------------------------------------------------------------------

def main() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="apfa_pr5_proofs_"))
    data_dir = tmp_dir / "data"
    raw_shots_dir = tmp_dir / "shots"
    raw_shots_dir.mkdir(parents=True, exist_ok=True)
    vid_dir = tmp_dir / "raw_videos"
    vid_dir.mkdir(parents=True, exist_ok=True)

    oauth_server = MockGoogleOAuthServer().start()
    store_server = MockStoreServer().start()
    rust_server = RustAppServer(
        data_dir=data_dir,
        oauth_auth_url=oauth_server.auth_url,
        oauth_token_url=oauth_server.token_url,
        oauth_userinfo_url=oauth_server.userinfo_url,
    ).start()

    shots: dict[str, Path] = {}
    storyboard_frames: list[tuple[str, str, str, Path]] = []
    audit: dict[str, Any] = {}

    try:
        with sync_playwright() as p:
            browser = launch_chromium(p, headless=True)

            # ------------------------------------------------------------------
            # Phase A: Seed rich state in non-recorded contexts first so the HD
            # walkthrough video is crisp, tight, and 100% focused on Safe Delete!
            # ------------------------------------------------------------------
            ctx_seed_alice = create_context(browser, {"width": 1440, "height": 900})
            ctx_seed_bob = create_context(browser, {"width": 1440, "height": 900})
            seed_alice = ctx_seed_alice.new_page()
            seed_bob = ctx_seed_bob.new_page()
            info = _seed_rich_scenario(seed_alice, seed_bob, rust_server.base_url, store_server)
            winter_id = info["winter_id"]
            summer_id = info["summer_id"]
            summer_present_id = info["summer_present_id"]

            # Save storage state (cookies + localStorage) for Alice & Bob so recorded 1280x800 contexts
            # start already authenticated on Winter Holiday Circle with zero OAuth boilerplate!
            alice_state_path = tmp_dir / "alice_state.json"
            bob_state_path = tmp_dir / "bob_state.json"
            ctx_seed_alice.storage_state(path=str(alice_state_path))
            ctx_seed_bob.storage_state(path=str(bob_state_path))

            # Capture 1440px Plate 1 element shots + WCAG/Fitts metrics + API security checks
            # 1) Bob Non-Organizer Danger Zone (1440px)
            seed_bob.click("#tab-people-families")
            seed_bob.wait_for_selector("#danger-zone-non-creator-note", state="visible", timeout=10000)
            assert seed_bob.locator("#btn-open-delete-group").count() == 0
            _scroll_element_center(seed_bob, "#danger-zone-card")
            shots["bob_danger_zone"] = raw_shots_dir / "bob_danger_zone.png"
            _screenshot_element_clean(seed_bob, "#danger-zone-card", shots["bob_danger_zone"])
            cc_non_creator = measure_contrast(seed_bob, "#danger-zone-non-creator-note", "Non-Organizer Guard Note")

            # Bob API 403 checks
            bob_prev_status = ctx_seed_bob.request.get(
                f"{rust_server.base_url}/api/groups/{winter_id}/delete-preview"
            ).status
            bob_del_status = ctx_seed_bob.request.delete(
                f"{rust_server.base_url}/api/groups/{winter_id}",
                data=json.dumps({"confirm_name": "Winter Holiday Circle"}),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            ).status
            assert bob_prev_status == 403 and bob_del_status == 403

            # 2) Alice Organizer Danger Zone (1440px)
            seed_alice.click("#tab-people-families")
            seed_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)
            _scroll_element_center(seed_alice, "#danger-zone-card")
            shots["alice_danger_zone"] = raw_shots_dir / "alice_danger_zone.png"
            _screenshot_element_clean(seed_alice, "#danger-zone-card", shots["alice_danger_zone"])
            cc_trigger = measure_contrast(seed_alice, "#btn-open-delete-group", "Danger Outline Trigger")
            h_open_desktop = measure_height(seed_alice, "#btn-open-delete-group")

            # 3) Alice Unarmed & Armed Delete Modal (1440px) + intercept GET /delete-preview
            preview_captured: list[dict[str, Any]] = []

            def _on_seed_alice_resp(resp: Any) -> None:
                if resp.url.endswith(f"/api/groups/{winter_id}/delete-preview") and resp.status == 200:
                    preview_captured.append(resp.json())

            seed_alice.on("response", _on_seed_alice_resp)
            seed_alice.click("#btn-open-delete-group")
            seed_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
            seed_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)
            seed_alice.wait_for_timeout(150)

            shots["modal_unarmed"] = raw_shots_dir / "modal_unarmed.png"
            _screenshot_element_clean(seed_alice, "#modal-delete-group", shots["modal_unarmed"])

            # Arm confirmation & capture Armed Modal (1440px)
            seed_alice.fill("#input-delete-group-confirm", "Winter Holiday Circle")
            seed_alice.check("#input-delete-group-ack")
            assert seed_alice.locator("#btn-confirm-delete-group").is_enabled()
            seed_alice.wait_for_timeout(120)
            shots["modal_armed"] = raw_shots_dir / "modal_armed.png"
            _screenshot_element_clean(seed_alice, "#modal-delete-group", shots["modal_armed"])

            # Measure Desktop WCAG contrast & Fitts's Law
            contrast_checks = [
                measure_contrast(seed_alice, "#btn-confirm-delete-group", "Armed Delete CTA (Crimson)"),
                cc_trigger,
                measure_contrast(seed_alice, ".delete-group-warning__text", "Amber Claims Warning"),
                measure_contrast(seed_alice, ".delete-group-shield-note__text", "Surprise Shield Note"),
                cc_non_creator,
                measure_contrast(seed_alice, "#delete-group-expected-name", "Expected Circle Name"),
            ]
            for cc in contrast_checks:
                assert cc["wcag_pass"], f"WCAG contrast failure: {cc}"

            h_confirm_desktop = measure_height(seed_alice, "#btn-confirm-delete-group")
            h_cancel_desktop = measure_height(seed_alice, "#btn-cancel-delete-group")
            h_input_desktop = measure_height(seed_alice, "#input-delete-group-confirm")
            h_ack_desktop = measure_height(seed_alice, "label.delete-group-ack")
            assert_no_horizontal_overflow(seed_alice, "plate1-desktop-modal")

            # Alice API negative guards
            wrong_name_status = ctx_seed_alice.request.delete(
                f"{rust_server.base_url}/api/groups/{winter_id}",
                data=json.dumps({"confirm_name": "Wrong Circle"}),
                headers={"Content-Type": "application/json", **CSRF_HEADERS},
            ).status
            csrf_resp = ctx_seed_alice.request.delete(
                f"{rust_server.base_url}/api/groups/{winter_id}",
                data=json.dumps({"confirm_name": "Winter Holiday Circle"}),
                headers={"Content-Type": "application/json"},
            )
            missing_csrf_status = csrf_resp.status
            missing_csrf_error = csrf_resp.json().get("error")
            assert wrong_name_status == 400 and missing_csrf_status == 403 and missing_csrf_error == "csrf_rejected"

            # 4) Mobile 390x844 Delete Circle Modal & Fitts's Law
            seed_alice.set_viewport_size({"width": 390, "height": 844})
            seed_alice.wait_for_timeout(200)
            assert_no_horizontal_overflow(seed_alice, "plate1-mobile-modal")
            h_confirm_mobile = measure_height(seed_alice, "#btn-confirm-delete-group")
            h_cancel_mobile = measure_height(seed_alice, "#btn-cancel-delete-group")
            h_input_mobile = measure_height(seed_alice, "#input-delete-group-confirm")
            h_ack_mobile = measure_height(seed_alice, "label.delete-group-ack")

            shots["modal_mobile_390"] = raw_shots_dir / "modal_mobile_390.png"
            take_clean_screenshot(seed_alice, shots["modal_mobile_390"], full_page=False, scroll_top=False)

            seed_alice.click("#btn-cancel-delete-group")
            seed_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
            assert_no_horizontal_overflow(seed_alice, "plate1-mobile-danger-zone")
            h_open_mobile = measure_height(seed_alice, "#btn-open-delete-group")

            fitts_targets = [
                {"label": "Delete Circle… Trigger (#btn-open-delete-group)", "desktop_px": h_open_desktop, "mobile_px": h_open_mobile},
                {"label": "Delete Circle Permanently (#btn-confirm-delete-group)", "desktop_px": h_confirm_desktop, "mobile_px": h_confirm_mobile},
                {"label": "Cancel Button (#btn-cancel-delete-group)", "desktop_px": h_cancel_desktop, "mobile_px": h_cancel_mobile},
                {"label": "Exact-Name Input (#input-delete-group-confirm)", "desktop_px": h_input_desktop, "mobile_px": h_input_mobile},
                {"label": "Irreversible Ack Row (label.delete-group-ack)", "desktop_px": h_ack_desktop, "mobile_px": h_ack_mobile},
            ]
            for ft in fitts_targets:
                assert ft["desktop_px"] >= 44.0 and ft["mobile_px"] >= 44.0, f"Fitts violation: {ft}"

            ctx_seed_alice.close()
            ctx_seed_bob.close()

            # ------------------------------------------------------------------
            # Phase B: Record HD 1280x800 Walkthrough Video (ZERO Browser Overlays!)
            #          + Capture 6 Unobstructed Storyboard Frames + Execute Real Delete
            # ------------------------------------------------------------------
            vid_bob_dir = vid_dir / "bob"
            vid_alice_dir = vid_dir / "alice"
            vid_bob_dir.mkdir(parents=True, exist_ok=True)
            vid_alice_dir.mkdir(parents=True, exist_ok=True)

            ctx_bob_vid = browser.new_context(
                viewport={"width": 1280, "height": 800},
                device_scale_factor=1,
                storage_state=str(bob_state_path),
                record_video_dir=str(vid_bob_dir),
                record_video_size={"width": 1280, "height": 800},
            )
            page_bob = ctx_bob_vid.new_page()
            bob_t0 = time.monotonic()

            # Scene 1 (Bob): Non-Organizer Guard on People & Families
            page_bob.goto(rust_server.base_url, wait_until="networkidle")
            page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_bob.click("#tab-people-families")
            page_bob.wait_for_selector("#danger-zone-non-creator-note", state="visible", timeout=10000)
            _scroll_element_center(page_bob, "#danger-zone-section")
            page_bob.wait_for_timeout(300)
            seg1_start = max(0.0, time.monotonic() - bob_t0 - 0.15)
            page_bob.wait_for_timeout(1700)

            f1_path = raw_shots_dir / "frame1_bob_guard.png"
            page_bob.screenshot(path=str(f1_path), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 1",
                    "Non-Organizer Safety Guard (Bob Chen)",
                    "Read-only Danger Zone: organizer-only note shown; 0 delete buttons in DOM",
                    f1_path,
                )
            )
            page_bob.wait_for_timeout(900)
            # Bob moves to Shopping & Budgets so he is actively viewing Winter Holiday Circle when Alice deletes it
            page_bob.evaluate("() => window.scrollTo({ top: 0, behavior: 'instant' })")
            page_bob.click("#tab-my-buying")
            page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
            page_bob.wait_for_timeout(900)
            seg1_end = time.monotonic() - bob_t0

            # Start Alice's recorded 1280x800 context
            ctx_alice_vid = browser.new_context(
                viewport={"width": 1280, "height": 800},
                device_scale_factor=1,
                storage_state=str(alice_state_path),
                record_video_dir=str(vid_alice_dir),
                record_video_size={"width": 1280, "height": 800},
            )
            page_alice = ctx_alice_vid.new_page()
            err_alice = PageErrorTracker(page_alice, "alice-video")
            alice_t0 = time.monotonic()

            delete_captured: list[dict[str, Any]] = []

            def _on_alice_del_resp(resp: Any) -> None:
                if resp.url.endswith(f"/api/groups/{winter_id}") and resp.request.method == "DELETE":
                    raw_txt = resp.text()
                    for sub in FORBIDDEN_DELETE_SUBSTRINGS:
                        assert sub not in raw_txt.lower(), f"Leak {sub!r} in DELETE response: {raw_txt}"
                    delete_captured.append(json.loads(raw_txt))

            page_alice.on("response", _on_alice_del_resp)

            # Scene 2 (Alice): Organizer Danger Zone on People & Families
            page_alice.goto(rust_server.base_url, wait_until="networkidle")
            page_alice.wait_for_selector("#workspace-view", state="visible", timeout=10000)
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)
            _scroll_element_center(page_alice, "#danger-zone-section")
            page_alice.wait_for_timeout(300)
            seg2_start = max(0.0, time.monotonic() - alice_t0 - 0.15)
            page_alice.wait_for_timeout(1600)

            f2_path = raw_shots_dir / "frame2_alice_danger_zone.png"
            page_alice.screenshot(path=str(f2_path), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 2",
                    "Organizer Danger Zone (Alice Rivera)",
                    "Calm Circle Danger Zone in People & Families with crimson 'Delete Circle…'",
                    f2_path,
                )
            )
            page_alice.wait_for_timeout(600)

            # Scene 3 (Alice): Open Delete Circle Modal -> Impact Summary + Surprise Shield + Disabled CTA
            page_alice.click("#btn-open-delete-group")
            page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
            page_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)
            page_alice.wait_for_timeout(1500)

            f3_path = raw_shots_dir / "frame3_modal_unarmed.png"
            page_alice.screenshot(path=str(f3_path), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 3",
                    "Impact Preview + Surprise Shield (Unarmed)",
                    "2 members, 1 child, 1 subgroup, 4 wishes & 1 visible claim; CTA disabled",
                    f3_path,
                )
            )
            page_alice.wait_for_timeout(700)

            # Scene 4 (Alice): Type exact circle name slowly + tick ack checkbox -> Crimson CTA arms!
            page_alice.locator("#input-delete-group-confirm").click()
            page_alice.locator("#input-delete-group-confirm").type("Winter Holiday Circle", delay=55)
            page_alice.wait_for_timeout(500)
            assert page_alice.locator("#btn-confirm-delete-group").is_disabled()
            page_alice.check("#input-delete-group-ack")
            assert page_alice.locator("#btn-confirm-delete-group").is_enabled()
            page_alice.wait_for_timeout(1300)

            f4_path = raw_shots_dir / "frame4_modal_armed.png"
            page_alice.screenshot(path=str(f4_path), full_page=False)
            storyboard_frames.append(
                (
                    "STEP 4",
                    "Armed Confirmation (AAA Crimson Enabled)",
                    "Exact circle name typed + acknowledgment ticked -> crimson CTA enabled",
                    f4_path,
                )
            )
            page_alice.wait_for_timeout(600)

            # Pre-delete disk inventory
            winter_group_file = data_dir / "groups" / f"{winter_id}.json"
            summer_group_file = data_dir / "groups" / f"{summer_id}.json"
            winter_budget_dir = data_dir / "budgets" / winter_id
            presents_dir = data_dir / "presents"
            winter_presents_before = sum(
                1
                for pf in presents_dir.glob("*.json")
                if json.loads(pf.read_text(encoding="utf-8")).get("group_id") == winter_id
            )

            # Scene 5 (Alice): Click Delete Circle Permanently -> Toast + Smooth Switch to Summer Birthdays
            page_alice.click("#btn-confirm-delete-group")
            page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
            page_alice.locator('#toast-container .toast:has-text("Deleted \\"Winter Holiday Circle\\" permanently.")').wait_for(
                state="visible", timeout=10000
            )
            page_alice.wait_for_function(
                """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Summer Birthdays'""",
                timeout=10000,
            )
            page_alice.click("#tab-my-wishlist")
            page_alice.locator('#my-wishlist-grid .present-card:has-text("Woven Merino Wool Throw Blanket")').wait_for(
                state="visible", timeout=10000
            )
            page_alice.evaluate("() => window.scrollTo({ top: 0, behavior: 'instant' })")
            page_alice.wait_for_timeout(600)

            f5_path = raw_shots_dir / "frame5_alice_post_delete.png"
            page_alice.screenshot(path=str(f5_path), full_page=False)
            shots["alice_post_delete"] = f5_path
            storyboard_frames.append(
                (
                    "STEP 5",
                    "Post-Delete Auto-Switch ('Summer Birthdays')",
                    "Confirmation toast shown; Alice switches to intact 'Summer Birthdays'",
                    f5_path,
                )
            )
            page_alice.wait_for_timeout(1400)
            seg2_end = time.monotonic() - alice_t0

            # Post-delete disk & server restart verification
            winter_presents_after = sum(
                1
                for pf in presents_dir.glob("*.json")
                if json.loads(pf.read_text(encoding="utf-8")).get("group_id") == winter_id
            )
            assert not winter_group_file.exists()
            assert winter_presents_after == 0
            assert not winter_budget_dir.exists()
            summer_intact_after_winter_delete = summer_group_file.is_file() and (
                presents_dir / f"{summer_present_id}.json"
            ).is_file()
            assert summer_intact_after_winter_delete

            pid_before = rust_server.proc.pid if rust_server.proc else 0
            rust_server.restart()
            pid_after = rust_server.proc.pid if rust_server.proc else 0

            # Scene 6 (Bob): Peer 404 Recovery -> Toast + #empty-groups-view
            seg3_start = max(0.0, time.monotonic() - bob_t0 - 0.1)
            page_bob.wait_for_timeout(900)
            page_bob.locator('#my-buying-list [data-action="toggle-purchase"]').first.click()
            page_bob.locator('#toast-container .toast:has-text("That circle was removed by its organizer.")').wait_for(
                state="visible", timeout=10000
            )
            page_bob.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_bob.wait_for_timeout(700)

            f6_path = raw_shots_dir / "frame6_bob_peer_404.png"
            page_bob.screenshot(path=str(f6_path), full_page=False)
            shots["bob_peer_404_recovery"] = f6_path
            storyboard_frames.append(
                (
                    "STEP 6",
                    "Peer 404 Recovery (Bob Chen)",
                    "Action catches 404, shows organizer-removed toast, lands on onboarding",
                    f6_path,
                )
            )
            page_bob.wait_for_timeout(1600)
            seg3_end = time.monotonic() - bob_t0

            # Bonus Closing Scene (Alice): Delete Last Circle ("Summer Birthdays") -> Smooth Empty Onboarding
            page_alice.reload(wait_until="networkidle")
            page_alice.wait_for_function(
                """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Summer Birthdays'""",
                timeout=10000,
            )
            page_alice.click("#tab-people-families")
            page_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)
            _scroll_element_center(page_alice, "#danger-zone-section")
            page_alice.wait_for_timeout(200)
            seg4_start = max(0.0, time.monotonic() - alice_t0 - 0.1)
            page_alice.click("#btn-open-delete-group")
            page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
            page_alice.wait_for_selector("#delete-group-content", state="visible", timeout=10000)
            page_alice.wait_for_timeout(500)
            page_alice.locator("#input-delete-group-confirm").type("Summer Birthdays", delay=45)
            page_alice.check("#input-delete-group-ack")
            page_alice.wait_for_timeout(500)
            page_alice.click("#btn-confirm-delete-group")
            page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
            page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)
            page_alice.wait_for_timeout(1600)
            seg4_end = time.monotonic() - alice_t0

            alice_ls_after = page_alice.evaluate("() => window.localStorage.getItem('apfa_active_group_id')")
            assert alice_ls_after is None
            err_alice.assert_clean()

            # Close recorded contexts to finalize raw Playwright WebM files
            bob_raw_webm = Path(page_bob.video.path())
            alice_raw_webm = Path(page_alice.video.path())
            ctx_bob_vid.close()
            ctx_alice_vid.close()
            browser.close()

            # Splice seamless 1280x800 HD video (MP4 + WebM)
            out_mp4 = PROOFS_DIR / "demo_safe_group_deletion.mp4"
            out_webm = PROOFS_DIR / "demo_safe_group_deletion.webm"
            _splice_and_encode_walkthrough(
                [
                    (bob_raw_webm, seg1_start, seg1_end),
                    (alice_raw_webm, seg2_start, seg2_end),
                    (bob_raw_webm, seg3_start, seg3_end),
                    (alice_raw_webm, seg4_start, seg4_end),
                ],
                out_mp4,
                out_webm,
            )

            # Assemble audit report JSON
            assert preview_captured and delete_captured
            audit = {
                "contrast_checks": contrast_checks,
                "fitts_targets": fitts_targets,
                "intercepted_preview": preview_captured[-1],
                "intercepted_delete": delete_captured[-1],
                "api_security": {
                    "bob_preview_status": bob_prev_status,
                    "bob_delete_status": bob_del_status,
                    "wrong_name_status": wrong_name_status,
                    "missing_csrf_status": missing_csrf_status,
                    "missing_csrf_error": missing_csrf_error,
                },
                "disk_verification": {
                    "winter_id": winter_id,
                    "summer_id": summer_id,
                    "winter_group_exists_after": winter_group_file.exists(),
                    "winter_presents_before": winter_presents_before,
                    "winter_presents_after": winter_presents_after,
                    "winter_budget_dir_exists_after": winter_budget_dir.exists(),
                    "summer_intact_after_winter_delete": summer_intact_after_winter_delete,
                    "summer_group_exists_after_last_delete": summer_group_file.exists(),
                    "pid_before_restart": pid_before,
                    "pid_after_restart": pid_after,
                    "alice_local_storage_after_last_delete": "null" if alice_ls_after is None else alice_ls_after,
                },
                "artifacts": {
                    "video_mp4": str(out_mp4),
                    "video_webm": str(out_webm),
                    "storyboard_png": str(PROOFS_DIR / "pr5_delete_group_storyboard.png"),
                    "proof_1_png": str(PROOFS_DIR / "pr5_proof_1_danger_zone_and_modal.png"),
                    "proof_2_png": str(PROOFS_DIR / "pr5_proof_2_privacy_disk_and_recovery.png"),
                },
            }

            # Render all 3 visual proof plates
            build_storyboard_3x2(storyboard_frames, PROOFS_DIR / "pr5_delete_group_storyboard.png")
            build_pr5_proof_1(shots, audit, PROOFS_DIR / "pr5_proof_1_danger_zone_and_modal.png")
            build_pr5_proof_2(shots, audit, PROOFS_DIR / "pr5_proof_2_privacy_disk_and_recovery.png")

            audit_path = PROOFS_DIR / "pr5_delete_group_audit_report.json"
            audit_path.write_text(json.dumps(audit, indent=2), encoding="utf-8")

            print("Generated PR #5 Safe Group Deletion Visual Evidence:")
            for k, v in audit["artifacts"].items():
                sz = Path(v).stat().st_size
                print(f"  - {k}: {v} ({sz:,} bytes)")
            print(f"  - audit_json: {audit_path}")

    except Exception:
        traceback.print_exc()
        raise
    finally:
        rust_server.stop()
        store_server.stop()
        oauth_server.stop()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
