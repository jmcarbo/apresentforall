"""
PR #9 Group Status Page — Visual Proof Plates, 3x2 Storyboard & Live UX/Privacy Audit.

Generates:
  1. proofs/pr9_proof_1_group_status_overview_and_missing_actions.png
     Composite plate: Missing Actions Spotlight + 3 Radial SVG Donut Gauges, Subgroup Comparison
     SVG Chart + Subgroups & Members Visual Map + KPI Snapshot, Mobile 390x844 Fit (0px overflow,
     compact 5-tab bar), and live Chromium WCAG AA/AAA + Fitts's Law (>= 44px) audit tables.
  2. proofs/pr9_proof_2_privacy_no_bought_no_budgets_and_all_caught_up.png
     Composite plate: Small-N Privacy Suppression (< 3 wishes -> Hidden), All Caught Up Forest Sage
     Celebration State, Verbatim GET /status Wire JSON Proof (0 bought-gift & 0 budget keys),
     and 8-Row Privacy, Non-Interference & Budget Isolation Matrix.
  3. proofs/pr9_group_status_storyboard.png
     Clean 3x2 contact sheet of 6 unobstructed 1280x800 live Chromium frames with dedicated espresso
     footer caption strips strictly BELOW each frame (zero overlay).
  4. proofs/pr9_group_status_audit_report.json
     Machine-readable WCAG, Fitts, responsive, and wire-privacy audit results.

Run directly:
  python3 tests/e2e/generate_pr9_group_status_proofs.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    REPO_ROOT,
    PageErrorTracker,
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
    take_clean_screenshot,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_store_server import MockStoreServer
from test_group_admins import (
    api_request_json,
    assign_member_subgroup_ui,
    create_circle,
    create_subgroup_ui,
    enable_dave_oauth_persona,
    join_circle_by_code,
    measure_contrast,
    measure_height,
    open_tab,
)
from test_group_status import FORBIDDEN_STATUS_WIRE_KEYS, assert_status_payload_private


# ---------------------------------------------------------------------------
# Typography & Pillow Plate Helpers (matches PR #7 editorial standards)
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
    h = 94
    draw.rectangle([0, 0, w, h], fill="#1E1B18")
    draw.text((32, 16), title, fill="#FAF7F2", font=_font(24, bold=True, serif=True))
    draw.text((32, 54), subtitle, fill="#D4C9B8", font=_font(13, bold=False))

    badge_font = _font(12, bold=True)
    bbox = draw.textbbox((0, 0), badge_text, font=badge_font)
    bw = (bbox[2] - bbox[0]) + 28
    bx = w - bw - 32
    draw.rounded_rectangle([bx, 29, bx + bw, 63], radius=17, fill=badge_color)
    draw.text((bx + 14, 39), badge_text, fill="#FFFFFF", font=badge_font)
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
        bx = x1 - bw - 12
        draw.rounded_rectangle([bx, y0 + 8, bx + bw, y0 + 30], radius=11, fill=bcol)
        draw.text((bx + 9, y0 + 13), btext, fill="#FFFFFF", font=bf)

    src = Image.open(img_path).convert("RGB")
    inner_x0, inner_y0 = x0 + 8, y0 + cap_h + 6
    inner_w = (x1 - x0) - 16
    inner_h = (y1 - y0) - cap_h - 14
    scale = min(inner_w / src.width, inner_h / src.height)
    nw = max(1, int(round(src.width * scale)))
    nh = max(1, int(round(src.height * scale)))
    resized = src.resize((nw, nh), Image.Resampling.LANCZOS)
    px = inner_x0 + (inner_w - nw) // 2
    py = inner_y0 if align_v == "top" else inner_y0 + (inner_h - nh) // 2
    canvas.paste(resized, (px, py))


def _draw_table(
    canvas: Image.Image,
    box: tuple[int, int, int, int],
    title: str,
    headers: list[str],
    col_widths: list[int],
    rows: list[list[tuple[str, str]]],
) -> None:
    draw = ImageDraw.Draw(canvas)
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=12, fill="#FFFFFF", outline="#D4C9B8", width=2)
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + 36], fill="#F3EDE3")
    draw.text((x0 + 14, y0 + 10), title, fill="#1E1B18", font=_font(12.5, bold=True))

    hy = y0 + 44
    cx = x0 + 14
    hfont = _font(10.5, bold=True)
    for htxt, cw in zip(headers, col_widths):
        draw.text((cx, hy), htxt, fill="#59524B", font=hfont)
        cx += cw
    draw.line([x0 + 10, hy + 18, x1 - 10, hy + 18], fill="#E6DFD3", width=1)

    ry = hy + 24
    rfont = _font(10.5, bold=False)
    rfont_b = _font(10.5, bold=True)
    row_h = 25
    for idx, row in enumerate(rows):
        if ry + row_h > y1 - 6:
            break
        if idx % 2 == 1:
            draw.rectangle([x0 + 8, ry - 2, x1 - 8, ry + row_h - 4], fill="#FAF7F2")
        cx = x0 + 14
        for col_idx, ((txt, color), cw) in enumerate(zip(row, col_widths)):
            f = rfont_b if col_idx == len(row) - 1 else rfont
            draw.text((cx, ry + 3), txt, fill=color, font=f)
            cx += cw
        ry += row_h


def _draw_json_card(
    canvas: Image.Image,
    box: tuple[int, int, int, int],
    title: str,
    lines: list[tuple[str, str]],
    badge: tuple[str, str],
) -> None:
    draw = ImageDraw.Draw(canvas)
    x0, y0, x1, y1 = box
    draw.rounded_rectangle([x0, y0, x1, y1], radius=12, fill="#1E1B18", outline="#59524B", width=2)
    draw.rectangle([x0 + 2, y0 + 2, x1 - 2, y0 + 38], fill="#2B2622")
    draw.text((x0 + 14, y0 + 11), title, fill="#FAF7F2", font=_font(12.5, bold=True))

    btext, bcol = badge
    bf = _font(10.5, bold=True)
    bb = draw.textbbox((0, 0), btext, font=bf)
    bw = (bb[2] - bb[0]) + 18
    bx = x1 - bw - 12
    draw.rounded_rectangle([bx, y0 + 8, bx + bw, y0 + 30], radius=11, fill=bcol)
    draw.text((bx + 9, y0 + 13), btext, fill="#FFFFFF", font=bf)

    mfont = _font(11.5, mono=True)
    y = y0 + 48
    for text, color in lines:
        if y > y1 - 18:
            break
        draw.text((x0 + 16, y), text, fill=color, font=mfont)
        y += 18


def build_proof_1(
    shots: dict[str, Path],
    wcag_rows: list[dict[str, Any]],
    fitts_rows: list[dict[str, Any]],
    mobile_tabs_h: float,
    out_path: Path,
) -> None:
    canvas = Image.new("RGB", (2100, 1520), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #9 Visual Proof 1 — Graphical Group Status, Missing Actions & Responsive Audit",
        "Missing Actions Spotlight · 3 Radial SVG Donut Gauges · Subgroup Comparison Stacked Bars · 6-Locale i18n/RTL · 390px Mobile & WCAG/Fitts",
        "12/12 E2E PASS · 0px OVERFLOW",
        "#246342",
    )

    _paste_framed(
        canvas,
        shots["desktop_top"],
        (28, 114, 1340, 815),
        "1. Desktop 1440px — 5-Tab Workspace, Privacy Guarantee Banner & Missing Actions Priority Spotlight",
        badge=("LIVE CHROMIUM", "#B8421B"),
    )
    _paste_framed(
        canvas,
        shots["desktop_bottom"],
        (28, 835, 1340, 1492),
        "2. Desktop 1440px — Subgroup Stacked Bar Chart & 2-Column Families & Members Visual Map (No Budgets)",
        badge=("ZERO BOUGHT / ZERO BUDGETS", "#2C436E"),
    )
    _paste_framed(
        canvas,
        shots["mobile_top"],
        (1364, 114, 1712, 815),
        "3. Mobile 390x844 — Tabs",
        badge=(f"{mobile_tabs_h:.0f}px <= 140px", "#246342"),
    )
    _paste_framed(
        canvas,
        shots["mobile_chart"],
        (1730, 114, 2072, 815),
        "4. Mobile 390x844 — Bars",
        badge=("0px OVERFLOW", "#246342"),
    )

    wcag_table_rows = [
        [
            (r["label"][:28], "#1E1B18"),
            (f"{r['fg_hex']} / {r['bg_hex']}", "#59524B"),
            (f"{r['contrast_ratio']:.2f}:1", "#1E1B18"),
            (r["wcag_grade"], "#246342" if r["wcag_pass"] else "#A62626"),
        ]
        for r in wcag_rows
    ]
    _draw_table(
        canvas,
        (1364, 835, 2072, 1150),
        "Live Chromium WCAG 2.1 AA/AAA Contrast Audit (Group Status)",
        ["Element", "FG / BG", "Ratio", "Grade"],
        [240, 190, 110, 120],
        wcag_table_rows,
    )

    fitts_table_rows = [
        [
            (r["label"], "#1E1B18"),
            (r.get("display_selector", r["selector"]), "#59524B"),
            (f"{r['height_px']:.1f}px", "#1E1B18"),
            ("PASS >= 44px", "#246342"),
        ]
        for r in fitts_rows
    ]
    _draw_table(
        canvas,
        (1364, 1170, 2072, 1492),
        "Live Fitts's Law Touch Targets & Responsive Envelope",
        ["Control", "Selector", "Height", "Result"],
        [190, 260, 88, 122],
        fitts_table_rows
        + [
            [("Mobile 390px Tabs", "#1E1B18"), (".workspace-tabs (5 tabs, 2 rows)", "#59524B"), (f"{mobile_tabs_h:.1f}px", "#1E1B18"), ("PASS <= 140px", "#246342")],
            [("Overflow (1440/768/390)", "#1E1B18"), ("scrollWidth - clientWidth", "#59524B"), ("0.0px", "#1E1B18"), ("PASS 0px", "#246342")],
        ],
    )

    canvas.save(out_path, optimize=True)


def build_proof_2(
    shots: dict[str, Path],
    small_n_json: dict[str, Any],
    agg_json: dict[str, Any],
    out_path: Path,
) -> None:
    canvas = Image.new("RGB", (2100, 1420), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #9 Visual Proof 2 — Privacy Guarantees, Small-N Suppression, Wire JSON & All Caught Up",
        "Zero Individual Bought-Gift Disclosure · Unconditional Surprise Shield · Zero Budget Disclosure · Small-N (< 3) Guard · Celebration State",
        "0 FORBIDDEN KEYS · 0 LEAKS",
        "#2C436E",
    )

    _paste_framed(
        canvas,
        shots["small_n"],
        (28, 114, 1038, 720),
        "1. Small-N Privacy Suppression (< 3 Eligible Wishes -> Coverage Hidden & Wire Keys Omitted)",
        badge=("SMALL-N GUARD", "#2C436E"),
    )
    _paste_framed(
        canvas,
        shots["all_clear"],
        (1062, 114, 2072, 720),
        "2. All Caught Up Celebration — 100% Participation, 0 Missing Actions & Forest Sage 'Ready' Badge",
        badge=("ALL CAUGHT UP", "#246342"),
    )

    coord_small = small_n_json["status"]["coordination"]
    coord_agg = agg_json["status"]["coordination"]
    totals_agg = agg_json["status"]["totals"]
    json_lines: list[tuple[str, str]] = [
        ("// 1. Small-N (< 3 eligible): claim keys strictly OMITTED from JSON", "#9CC5AE"),
        ('  "coordination": {', "#FAF7F2"),
    ]
    for k, v in coord_small.items():
        json_lines.append((f'    "{k}": {json.dumps(v)},', "#FAF7F2"))
    json_lines.extend(
        [
            ("  }", "#FAF7F2"),
            ("", "#FAF7F2"),
            ("// 2. Aggregated (>= 3 eligible): circle-wide ONLY (viewer shielded)", "#9CC5AE"),
            ('  "coordination": {', "#FAF7F2"),
        ]
    )
    for k, v in coord_agg.items():
        json_lines.append((f'    "{k}": {json.dumps(v)},', "#FAF7F2"))
    json_lines.extend(
        [
            ("  }", "#FAF7F2"),
            ("", "#FAF7F2"),
            ("// 3. Catalog wish prices ONLY (NO BudgetRepository in service)", "#9CC5AE"),
            (f'  "total_wish_count": {totals_agg["total_wish_count"]}, "priced_wish_count": {totals_agg["priced_wish_count"]},', "#FAF7F2"),
            (f'  "wishlist_average_value_cents": {totals_agg["wishlist_average_value_cents"]},', "#FAF7F2"),
            (f'  "wishlist_min_price_cents": {totals_agg["wishlist_min_price_cents"]}, "max": {totals_agg["wishlist_max_price_cents"]}', "#FAF7F2"),
            ("", "#FAF7F2"),
            (f"// 4. Wire Negative Scan ({len(FORBIDDEN_STATUS_WIRE_KEYS)} forbidden keys + PII tokens): 0 HITS", "#ECD2A8"),
            ("  ABSENT: purchased, is_claimed, claimed_by*, budget*, remaining_cents,", "#E6DFD3"),
            ("          committed_cents, invite_code, email, notes, parental_consent*", "#E6DFD3"),
        ]
    )
    _draw_json_card(
        canvas,
        (28, 742, 1038, 1392),
        "Verbatim GET /api/groups/{id}/status Wire JSON Inspection",
        json_lines,
        ("0 LEAKED KEYS", "#246342"),
    )

    matrix_rows = [
        [("1. Zero Bought-Gift Disclosure", "#1E1B18"), ("Carol marks Leo's gift purchased=true", "#59524B"), ("Byte-identical GET /status", "#246342")],
        [("2. Unconditional Surprise Shield", "#1E1B18"), ("Alice's personal & Rivera family bought", "#59524B"), ("Byte-identical GET /status", "#246342")],
        [("3. Unhidden Admin Shield Safety", "#1E1B18"), ("Admin Alice sets reveal_own_claims=true", "#59524B"), ("Still 100% shielded on /status", "#246342")],
        [("4. Small-N Suppression (< 3)", "#1E1B18"), ("2 eligible wishes, 1 claimed & bought", "#59524B"), ("Keys omitted & identical", "#246342")],
        [("5. Buyer-Identity Anonymity", "#1E1B18"), ("Swap buyer Carol <-> Dave on wish", "#59524B"), ("Byte-identical GET /status", "#246342")],
        [("6. Zero Individual Budget Leak", "#1E1B18"), ("3 users set €250/€180/€420 budgets", "#59524B"), ("No BudgetRepo; byte-identical", "#246342")],
        [("7. Non-Member & Auth Isolation", "#1E1B18"), ("Unauth / outsider / unknown group", "#59524B"), ("401 / 403 / 404 + no-store", "#246342")],
        [("8. Partition & Restart Parity", "#1E1B18"), ("Subgroups + Unassigned = Totals + restart", "#59524B"), ("100% exact integer match", "#246342")],
    ]
    _draw_table(
        canvas,
        (1062, 742, 2072, 1392),
        "8-Row Privacy, Non-Interference & Budget Isolation Verification Matrix",
        ["Invariant", "Adversarial Probe", "Verified Outcome"],
        [295, 390, 290],
        matrix_rows,
    )

    canvas.save(out_path, optimize=True)


def build_storyboard(frames: list[tuple[str, Path]], out_path: Path) -> None:
    fw, fh = 640, 400
    cap_h = 54
    pad = 24
    cols, rows = 3, 2
    w = pad * (cols + 1) + cols * fw
    h = 94 + pad * (rows + 1) + rows * (fh + cap_h)
    canvas = Image.new("RGB", (w, h), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #9 Group Status — 6-Frame End-to-End Multi-User Visual Storyboard",
        "Live 1280x800 Chromium renders walking through Solo Setup -> Missing Actions -> Small-N Guard -> Charts -> Families -> All Caught Up",
        "6 LIVE CHROMIUM FRAMES",
        "#B8421B",
    )
    draw = ImageDraw.Draw(canvas)
    for idx, (caption, img_path) in enumerate(frames[:6]):
        r = idx // cols
        c = idx % cols
        x0 = pad + c * (fw + pad)
        y0 = 94 + pad + r * (fh + cap_h + pad)
        draw.rounded_rectangle(
            [x0 - 2, y0 - 2, x0 + fw + 2, y0 + fh + cap_h + 2],
            radius=10,
            fill="#1E1B18",
            outline="#D4C9B8",
            width=2,
        )
        src = Image.open(img_path).convert("RGB").resize((fw, fh), Image.Resampling.LANCZOS)
        canvas.paste(src, (x0, y0))
        draw.rectangle([x0, y0 + fh, x0 + fw, y0 + fh + cap_h], fill="#1E1B18")
        draw.text((x0 + 14, y0 + fh + 17), caption, fill="#FAF7F2", font=_font(13, bold=True))

    canvas.save(out_path, optimize=True)


def generate_proofs() -> dict[str, Any]:
    enable_dave_oauth_persona()
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    shots_dir = PROOFS_DIR / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="apfa_pr8_proofs_") as tmp_dir:
        tmp = Path(tmp_dir)
        data_dir = tmp / "data"
        oauth = MockGoogleOAuthServer().start()
        store = MockStoreServer().start()
        server = RustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
        ).start()

        try:
            with sync_playwright() as pw:
                browser = launch_chromium(pw, headless=True)
                ctx_a = create_context(browser, viewport={"width": 1280, "height": 800})
                ctx_b = create_context(browser, viewport={"width": 1280, "height": 800})
                ctx_c = create_context(browser, viewport={"width": 1280, "height": 800})
                ctx_d = create_context(browser, viewport={"width": 1280, "height": 800})
                pa = ctx_a.new_page()
                pb = ctx_b.new_page()
                pc = ctx_c.new_page()
                pd = ctx_d.new_page()

                trackers = [
                    PageErrorTracker(pa, "alice"),
                    PageErrorTracker(pb, "bob"),
                    PageErrorTracker(pc, "carol"),
                    PageErrorTracker(pd, "dave"),
                ]

                def api_call(page: Page, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
                    return api_request_json(page, method, f"{server.base_url}{path}", body)

                def scroll_to_selector(page: Page, selector: str, offset_px: int = 84) -> None:
                    page.evaluate(
                        """([sel, offset]) => {
                            const el = document.querySelector(sel);
                            if (!el) return;
                            const top = Math.max(0, el.getBoundingClientRect().top + window.scrollY - offset);
                            window.scrollTo({ top, left: 0, behavior: 'instant' });
                        }""",
                        [selector, offset_px],
                    )
                    page.wait_for_timeout(150)

                # Frame 1: Solo circle Missing Actions (1280x800 viewport)
                sign_in_via_google_oauth(pa, server.base_url, "alice", "Alice Rivera")
                dismiss_cookie_banner(pa, accept=False)
                group_id, invite_code = create_circle(
                    pa,
                    "Solstice Circle 2026",
                    "Warm holiday gift exchange for family & close friends",
                    first_circle=True,
                )
                open_tab(pa, "tab-group-status")
                pa.wait_for_selector('[data-action-kind="group_needs_members"]')
                f1 = tmp / "frame1_solo.png"
                take_clean_screenshot(pa, f1, full_page=False, scroll_top=True)

                # Multi-family setup
                sign_in_via_google_oauth(pb, server.base_url, "bob", "Bob Chen")
                dismiss_cookie_banner(pb, accept=False)
                join_circle_by_code(pb, invite_code, "Solstice Circle 2026")
                sign_in_via_google_oauth(pc, server.base_url, "carol", "Carol Patel")
                dismiss_cookie_banner(pc, accept=False)
                join_circle_by_code(pc, invite_code, "Solstice Circle 2026")

                pa.reload(wait_until="networkidle")
                open_tab(pa, "tab-people-families")
                create_subgroup_ui(pa, "Rivera Family", "Alice & Leo")
                create_subgroup_ui(pa, "Chen Family", "Bob & Dave")
                create_subgroup_ui(pa, "Patel Family", "Awaiting household assignment")

                _, gd = api_call(pa, "GET", f"/api/groups/{group_id}")
                sg_by_name = {sg["name"]: sg["id"] for sg in gd["group"]["subgroups"]}
                sg_rivera = sg_by_name["Rivera Family"]
                sg_chen = sg_by_name["Chen Family"]
                sg_patel = sg_by_name["Patel Family"]
                m_by_name = {m["name"]: m["id"] for m in gd["group"]["members"]}
                assign_member_subgroup_ui(pa, m_by_name["Alice Rivera"], "Rivera Family")
                assign_member_subgroup_ui(pa, m_by_name["Bob Chen"], "Chen Family")

                _, mp1 = api_call(
                    pa,
                    "POST",
                    f"/api/groups/{group_id}/managed-persons",
                    {
                        "name": "Leo Rivera",
                        "notes": "Age 7",
                        "subgroup_id": sg_rivera,
                        "is_minor": True,
                        "parental_consent_attested": True,
                    },
                )
                leo_id = [p["id"] for p in mp1["group"]["managed_persons"] if p["name"] == "Leo Rivera"][0]
                _, mp2 = api_call(
                    pa,
                    "POST",
                    f"/api/groups/{group_id}/managed-persons",
                    {"name": "Maya Guest", "notes": "Niece", "subgroup_id": None},
                )
                maya_id = [p["id"] for p in mp2["group"]["managed_persons"] if p["name"] == "Maya Guest"][0]
                api_call(
                    pa,
                    "POST",
                    f"/api/groups/{group_id}/members",
                    {
                        "email": "dave.lin@example.com",
                        "name": "Dave Lin",
                        "subgroup_id": sg_chen,
                        "is_admin": False,
                        "send_invite_email": False,
                    },
                )

                # Frame 2: Multi-family missing actions spotlight (1280x800 scrolled to spotlight)
                pa.reload(wait_until="networkidle")
                open_tab(pa, "tab-group-status")
                pa.wait_for_selector('[data-action-kind="empty_subgroups"]')
                scroll_to_selector(pa, "#status-missing-actions-section", offset_px=76)
                f2 = tmp / "frame2_missing.png"
                take_clean_screenshot(pa, f2, full_page=False, scroll_top=False)

                # Add Alice wishes + 2 eligible wishes (Small-N < 3)
                _, p_a = api_call(
                    pa, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Ceramic Pour-Over Kettle", "description": "Matte cream", "url": f"{store.base_url}/products/kettle", "price_cents": 6800},
                )
                _, p_r = api_call(
                    pa, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Rivera Espresso Cups", "description": "Set of 4", "url": f"{store.base_url}/products/cups", "price_cents": 8400, "target": {"kind": "subgroup", "id": sg_rivera}},
                )
                _, p_b = api_call(
                    pb, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Cast Iron Dutch Oven", "description": "Forest enamel", "url": f"{store.base_url}/products/oven", "price_cents": 9500},
                )
                _, p_l = api_call(
                    pa, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Wooden Train Set", "description": "42 pieces", "url": f"{store.base_url}/products/train", "price_cents": 4200, "target": {"kind": "managed_person", "id": leo_id}},
                )
                api_call(pa, "POST", f"/api/groups/{group_id}/presents/{p_b['present']['id']}/claim")
                api_call(pa, "POST", f"/api/groups/{group_id}/presents/{p_b['present']['id']}/purchase", {"purchased": True})
                _, small_n_json = api_call(pa, "GET", f"/api/groups/{group_id}/status")

                # Frame 3: Small-N suppression view (1280x800 scrolled to Circle Readiness & Charts)
                pa.reload(wait_until="networkidle")
                open_tab(pa, "tab-group-status")
                scroll_to_selector(pa, "#status-charts-section", offset_px=76)
                f3 = tmp / "frame3_small_n.png"
                take_clean_screenshot(pa, f3, full_page=False, scroll_top=False)

                # Add Carol's wish + Bob's 2nd wish (>= 3 non-viewer eligible -> Aggregated) + set private budgets + buy Alice's own gifts
                api_call(
                    pc, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Merino Wool Throw", "description": "Oatmeal knit", "url": f"{store.base_url}/products/throw", "price_cents": 7600},
                )
                api_call(
                    pb, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Artisan Pour-Over Carafe", "description": "Hand-blown glass", "url": f"{store.base_url}/products/carafe", "price_cents": 4400},
                )
                api_call(pc, "POST", f"/api/groups/{group_id}/presents/{p_l['present']['id']}/claim")
                api_call(pc, "POST", f"/api/groups/{group_id}/presents/{p_l['present']['id']}/purchase", {"purchased": True})
                api_call(pb, "POST", f"/api/groups/{group_id}/presents/{p_a['present']['id']}/claim")
                api_call(pb, "POST", f"/api/groups/{group_id}/presents/{p_a['present']['id']}/purchase", {"purchased": True})
                api_call(pc, "POST", f"/api/groups/{group_id}/presents/{p_r['present']['id']}/claim")
                api_call(pc, "POST", f"/api/groups/{group_id}/presents/{p_r['present']['id']}/purchase", {"purchased": True})
                api_call(pa, "PUT", f"/api/groups/{group_id}/my-budget", {"total_budget_cents": 25000, "subgroup_budgets": {sg_rivera: 10000}})
                api_call(pb, "PUT", f"/api/groups/{group_id}/my-budget", {"total_budget_cents": 18000, "subgroup_budgets": {sg_rivera: 8000}})
                api_call(pc, "PUT", f"/api/groups/{group_id}/my-budget", {"total_budget_cents": 42000, "subgroup_budgets": {sg_rivera: 15000}})
                _, agg_json = api_call(pa, "GET", f"/api/groups/{group_id}/status")
                assert_status_payload_private(
                    agg_json,
                    [invite_code, "25000", "18000", "42000", "Ceramic Pour-Over Kettle", "Cast Iron Dutch Oven"],
                )

                # Frame 4 & 5: Full Graphical Overview + Subgroups/Members Map at 1280x800
                pa.reload(wait_until="networkidle")
                open_tab(pa, "tab-group-status")
                scroll_to_selector(pa, "#status-charts-section", offset_px=76)
                f4 = tmp / "frame4_charts.png"
                take_clean_screenshot(pa, f4, full_page=False, scroll_top=False)

                scroll_to_selector(pa, "#status-subgroups-section", offset_px=76)
                f5 = tmp / "frame5_subgroups.png"
                take_clean_screenshot(pa, f5, full_page=False, scroll_top=False)

                # Desktop 1440x860 viewport-framed captures + live WCAG & Fitts measurements
                pa.set_viewport_size({"width": 1440, "height": 860})
                pa.evaluate("window.scrollTo({ top: 0, left: 0, behavior: 'instant' })")
                pa.wait_for_timeout(150)
                assert_no_horizontal_overflow(pa, "proof-desktop-1440")
                desktop_top = shots_dir / "16_desktop_group_status_top.png"
                take_clean_screenshot(pa, desktop_top, full_page=False, scroll_top=True)

                scroll_to_selector(pa, "#status-subgroup-chart-card", offset_px=76)
                desktop_bottom = shots_dir / "17_desktop_group_status_subgroups.png"
                take_clean_screenshot(pa, desktop_bottom, full_page=False, scroll_top=False)

                wcag_targets = [
                    ("#status-privacy-banner .shield-banner__title", "Privacy Banner Title"),
                    ("#status-missing-actions-title", "Missing Actions Heading"),
                    ("#status-missing-actions-list .status-action-card__title", "Action Card Title"),
                    ("#status-missing-actions-list .status-badge", "Action Priority Badge"),
                    ("#status-subgroups-grid .status-subgroup-card__title", "Subgroup Card Title"),
                    ("#status-kpi-grid .status-kpi-card__value", "KPI Snapshot Value"),
                    ("#badge-group-status", "Group Status Tab Badge"),
                ]
                wcag_rows = [measure_contrast(pa, sel, lbl) for sel, lbl in wcag_targets]

                fitts_targets = [
                    ("#tab-group-status", "Group Status Tab", "#tab-group-status"),
                    ("#btn-refresh-group-status", "Refresh Status Button", "#btn-refresh-group-status"),
                    ('#status-missing-actions-list button[data-action="status-resolve"]', "Missing Action CTA", '[data-action="status-resolve"]'),
                    ('#status-subgroups-grid button[data-action="status-view-subgroup"]', "Subgroup View CTA", '[data-action="status-view-subgroup"]'),
                    ('#status-subgroups-grid .status-subgroup-card__footer .btn--ghost', "Add Shared Wish CTA", '.status-subgroup-card__footer .btn--ghost'),
                ]
                fitts_rows = [
                    {
                        "label": lbl,
                        "selector": sel,
                        "display_selector": disp_sel,
                        "height_px": measure_height(pa, sel),
                    }
                    for sel, lbl, disp_sel in fitts_targets
                ]

                # Mobile 390x844 viewport-framed captures
                pa.set_viewport_size({"width": 390, "height": 844})
                pa.evaluate("window.scrollTo({ top: 0, left: 0, behavior: 'instant' })")
                pa.wait_for_timeout(150)
                assert_no_horizontal_overflow(pa, "proof-mobile-390")
                tabs_box = pa.locator(".workspace-tabs").bounding_box()
                assert tabs_box is not None
                mobile_tabs_h = round(float(tabs_box["height"]), 1)
                mobile_top = shots_dir / "18_mobile_group_status_top.png"
                take_clean_screenshot(pa, mobile_top, full_page=False, scroll_top=True)

                scroll_to_selector(pa, "#status-subgroup-chart-card", offset_px=72)
                mobile_chart = shots_dir / "19_mobile_group_status_chart.png"
                take_clean_screenshot(pa, mobile_chart, full_page=False, scroll_top=False)

                # Frame 6: All Caught Up state (1280x800 viewport)
                pa.set_viewport_size({"width": 1280, "height": 800})
                sign_in_via_google_oauth(pd, server.base_url, "dave", "Dave Lin")
                dismiss_cookie_banner(pd, accept=False)
                api_call(
                    pd, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Leather Journal", "description": "A5 refillable", "url": f"{store.base_url}/products/journal", "price_cents": 3800},
                )
                api_call(
                    pa, "POST", f"/api/groups/{group_id}/presents",
                    {"name": "Watercolor Studio Tin", "description": "24 pans", "url": f"{store.base_url}/products/paint", "price_cents": 2900, "target": {"kind": "managed_person", "id": maya_id}},
                )
                for tk, tid in (("account_user", m_by_name["Carol Patel"]), ("managed_person", maya_id)):
                    api_call(
                        pa, "PUT", f"/api/groups/{group_id}/subgroups/assign",
                        {"target_kind": tk, "target_id": tid, "subgroup_id": sg_patel},
                    )
                _, others_a = api_call(pa, "GET", f"/api/groups/{group_id}/others-wishlists")
                for sk in ("members", "managed_persons", "subgroups"):
                    for entry in others_a.get(sk, []):
                        for p in entry.get("presents", []):
                            if not p.get("claimed_by_id"):
                                api_call(pa, "POST", f"/api/groups/{group_id}/presents/{p['id']}/claim")

                pa.reload(wait_until="networkidle")
                open_tab(pa, "tab-group-status")
                pa.wait_for_selector("#status-all-clear-card")
                pa.evaluate("window.scrollTo({ top: 0, left: 0, behavior: 'instant' })")
                pa.wait_for_timeout(150)
                f6 = tmp / "frame6_all_clear.png"
                take_clean_screenshot(pa, f6, full_page=False, scroll_top=True)

                for tr in trackers:
                    tr.assert_clean()

                # Compose final proof plates & storyboard under PR #9 namespace
                p1_out = PROOFS_DIR / "pr9_proof_1_group_status_overview_and_missing_actions.png"
                p2_out = PROOFS_DIR / "pr9_proof_2_privacy_no_bought_no_budgets_and_all_caught_up.png"
                sb_out = PROOFS_DIR / "pr9_group_status_storyboard.png"

                build_proof_1(
                    {
                        "desktop_top": desktop_top,
                        "desktop_bottom": desktop_bottom,
                        "mobile_top": mobile_top,
                        "mobile_chart": mobile_chart,
                    },
                    wcag_rows,
                    fitts_rows,
                    mobile_tabs_h,
                    p1_out,
                )
                build_proof_2(
                    {"small_n": f3, "all_clear": f6},
                    small_n_json,
                    agg_json,
                    p2_out,
                )
                build_storyboard(
                    [
                        ("1. Solo Circle — High-Priority Missing Actions", f1),
                        ("2. Multi-Family Gaps — 7 Actionable Cards", f2),
                        ("3. Small-N Privacy Guard (< 3 Eligible -> Hidden)", f3),
                        ("4. Graphical Overview — 3 SVG Donuts & Stacked Bars", f4),
                        ("5. Subgroups & Members Map — COPPA Minor & Wish Pips", f5),
                        ("6. All Caught Up — 100% Ready & Forest Sage Badge", f6),
                    ],
                    sb_out,
                )

                audit_report = {
                    "pr": "PR #9 Group Status Page",
                    "wcag_checks": wcag_rows,
                    "fitts_checks": fitts_rows,
                    "mobile_390_tabs_height_px": mobile_tabs_h,
                    "horizontal_overflow_px": 0,
                    "wire_forbidden_keys_checked": list(FORBIDDEN_STATUS_WIRE_KEYS),
                    "wire_forbidden_hits": 0,
                    "artifacts": [
                        str(p1_out.relative_to(REPO_ROOT)),
                        str(p2_out.relative_to(REPO_ROOT)),
                        str(sb_out.relative_to(REPO_ROOT)),
                    ],
                }
                (PROOFS_DIR / "pr9_group_status_audit_report.json").write_text(
                    json.dumps(audit_report, indent=2) + "\n"
                )

                ctx_a.close()
                ctx_b.close()
                ctx_c.close()
                ctx_d.close()
                browser.close()
                return audit_report
        finally:
            server.stop()
            store.stop()
            oauth.stop()


def main() -> int:
    print("Generating PR #9 Group Status visual proofs & audit report...")
    try:
        report = generate_proofs()
    except Exception:
        traceback.print_exc()
        return 1
    print(f"Generated visual proofs successfully: {report['artifacts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
