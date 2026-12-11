"""
Tier B Live Chromium Formal Prover for Global Search, Faceted Filtering,
Universal Progressive-Disclosure List Toolbars & Cross-Surface UI/UX Consistency.

Empirically verifies Verus Theorems 52–56 against the LIVE Rust server + real
Chromium rendering engine across ALL 10 canonical list surfaces, ALL 6 locales
(en, es, ca, fr, de, ar RTL), and viewports (1440x900, 1280x800, 1200x800,
1024x768, 390x844):

  - Theorem 52: Global Search Surprise-Shield Observational Non-Interference
                (recipient wishes strictly blind even with admin_reveal_own_claims)
  - Theorem 53: Cross-Group Isolation & Zero Existence Oracle (uniform 404)
  - Theorem 54: Disjunctive Facet Count Conservation & Exact Grouping Partition
  - Theorem 55: Formal UI/UX Consistency across ALL 10/10 canonical surfaces,
                Zero-Clutter Progressive Disclosure (< 3 items hidden, live 3 -> 2
                deletion auto-reset, >= 3 items canonical <= 64.5px height, <= 4px
                cross-surface variance, <= 4 primary controls, Fitts >= 44px,
                zero double-toolbar clutter) + Desktop Single-Row Header (24/24)
  - Theorem 56: XSS-Safe <mark> Highlighting (zero HTML injection), Keyboard Nav,
                Cross-Circle & Same-Circle Deep-Links with zero focus theft,
                Entity Pill Focus Preservation, Drawer/Chip Focus Retention,
                Escape Focus Restore, Logout DOM Wipe, RTL Mirroring Symmetry,
                Standard AA >= 4.5:1 & High-Contrast AAA >= 7.0:1, & 6-Locale Parity

Proof artifacts emitted:
  1. proofs/pr20_search_global_and_facets.png
  2. proofs/pr20_ux_consistency_matrix.png
  3. proofs/pr20_search_formal_report.json

Run directly:
  python3 tests/e2e/test_search_and_ux_consistency.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from PIL import Image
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
from test_formal_visual_i18n_proofs import (
    DESKTOP_VIEWPORTS,
    LOCALES,
    _draw_header,
    _draw_table,
    _paste_panel,
    check_no_i18n_leaks,
    switch_locale,
    verify_five_tabs_desktop,
    verify_mobile_390_envelope,
    verify_single_row_header,
)
from test_group_admins import (
    api_request_json,
    create_circle,
    create_subgroup_ui,
    enable_dave_oauth_persona,
    join_circle_by_code,
    measure_contrast,
    open_tab,
)

EXPECTED_RESEND_KEY = "fake-e2e-search-resend-key"
EXPECTED_MAIL_FROM = "A Present For All <gifts@example.com>"


def measure_toolbar_geometry(page: Page, mount_selector: str, surface_name: str) -> dict[str, Any]:
    """Measure live DOM geometry of a canonical .list-toolbar inside mount_selector."""
    res = page.evaluate(
        """(sel) => {
            const mount = document.querySelector(sel);
            if (!mount) return { found: false, reason: 'missing mount ' + sel };
            const style = window.getComputedStyle(mount);
            if (mount.hidden || style.display === 'none') {
                return { found: true, visible: false };
            }
            const tb = mount.querySelector('.list-toolbar');
            if (!tb) return { found: true, visible: false, reason: 'no .list-toolbar child' };
            const tbRect = tb.getBoundingClientRect();
            const row = tb.querySelector('.list-toolbar__primary');
            if (!row) return { found: true, visible: true, error: 'missing .list-toolbar__primary' };
            const rowRect = row.getBoundingClientRect();
            const primaryControls = Array.from(row.children).filter((el) => {
                if (el.tagName === 'LABEL' && el.classList.contains('sr-only')) return false;
                const cs = window.getComputedStyle(el);
                const r = el.getBoundingClientRect();
                return !el.hidden && cs.display !== 'none' && cs.visibility !== 'hidden' && r.width > 0 && r.height > 0;
            });
            const primaryCys = primaryControls.map((el) => {
                const r = el.getBoundingClientRect();
                return r.top + r.height / 2;
            });
            const cySpread = primaryCys.length
                ? Math.round((Math.max(...primaryCys) - Math.min(...primaryCys)) * 10) / 10
                : 0;
            const interactives = Array.from(row.querySelectorAll('input, select, button')).filter((el) => {
                const cs = window.getComputedStyle(el);
                const r = el.getBoundingClientRect();
                return !el.hidden && cs.display !== 'none' && cs.visibility !== 'hidden' && r.width > 0 && r.height > 0;
            });
            const rects = interactives.map((el) => {
                const r = el.getBoundingClientRect();
                return {
                    tag: el.tagName,
                    cls: el.className,
                    x: Math.round(r.left * 10) / 10,
                    y: Math.round(r.top * 10) / 10,
                    w: Math.round(r.width * 10) / 10,
                    h: Math.round(r.height * 10) / 10,
                    right: Math.round(r.right * 10) / 10,
                    bottom: Math.round(r.bottom * 10) / 10,
                };
            });
            const fittsFail = rects.filter((r) => r.h < 43.5 || r.w < 43.5);
            const overlaps = [];
            for (let i = 0; i < rects.length; i++) {
                for (let j = i + 1; j < rects.length; j++) {
                    const a = rects[i], b = rects[j];
                    const ix = Math.min(a.right, b.right) - Math.max(a.x, b.x);
                    const iy = Math.min(a.bottom, b.bottom) - Math.max(a.y, b.y);
                    if (ix > 1.0 && iy > 1.0) overlaps.push([a.cls, b.cls, ix, iy]);
                }
            }
            const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
            return {
                found: true,
                visible: true,
                toolbarHeight: Math.round(tbRect.height * 10) / 10,
                rowHeight: Math.round(rowRect.height * 10) / 10,
                cySpread,
                primaryControlCount: primaryControls.length,
                interactiveCount: rects.length,
                fittsFail,
                overlaps,
                overflowPx,
                minInteractiveH: rects.length ? Math.min(...rects.map((r) => r.h)) : 0,
                rects,
            };
        }""",
        mount_selector,
    )
    assert res["found"], f"Mount missing for {surface_name}: {res}"
    if res["visible"]:
        assert "error" not in res, f"Theorem 55 FAILED [{surface_name}]: {res}"
        assert 1 <= res["primaryControlCount"] <= 4, (
            f"Theorem 55 FAILED [{surface_name}]: primary controls {res['primaryControlCount']} not in 1..=4"
        )
        assert res["interactiveCount"] >= 1 and res["minInteractiveH"] >= 43.5, (
            f"Theorem 55 Fitts non-vacuity FAILED [{surface_name}]: {res}"
        )
        assert res["toolbarHeight"] <= 64.5, (
            f"Theorem 55 FAILED [{surface_name}]: collapsed toolbar height {res['toolbarHeight']}px > 64.5px"
        )
        assert res["cySpread"] <= 4.0, (
            f"Theorem 55 Alignment FAILED [{surface_name}]: primary control cySpread {res['cySpread']}px > 4px"
        )
        assert not res["fittsFail"], f"Theorem 55 Fitts FAILED [{surface_name}]: {res['fittsFail']}"
        assert not res["overlaps"], f"Theorem 55 Overlap FAILED [{surface_name}]: {res['overlaps']}"
        assert res["overflowPx"] == 0, f"Theorem 55 Overflow FAILED [{surface_name}]: {res['overflowPx']}px"
    return {"surface": surface_name, **res}


def build_search_plate_1(shots: dict[str, Path], out_path: Path) -> None:
    canvas = Image.new("RGB", (2100, 1480), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #20 Proof 1 — Global Search Command Palette, Live Facets, Grouping & Surprise Shield",
        "Cmd/Ctrl+K Palette · Multi-Circle Scope · Disjunctive Facets · XSS-Safe <mark> · Surprise-Shield Blindness · RTL Arabic",
        "THEOREMS 52–56 VERIFIED",
        "#246342",
    )
    _paste_panel(
        canvas,
        shots["palette_en"],
        (28, 114, 1038, 770),
        "1. Global Search Palette (en) — Cross-Circle Facets, Status Filter & XSS-Safe <mark>",
        badge=("DISJUNCTIVE FACETS", "#246342"),
    )
    _paste_panel(
        canvas,
        shots["palette_ar"],
        (1062, 114, 2072, 770),
        "2. Global Search Palette (ar RTL) — Mirrored Logical Layout & Localized Facet Counts",
        badge=("RTL MIRROR PROVED", "#2C436E"),
    )
    _paste_panel(
        canvas,
        shots["list_toolbar_grouped"],
        (28, 792, 1038, 1452),
        "3. Universal List Toolbar (Others' Wishlists) — Collapsed 1-Row Bar + Faceted Grouping",
        badge=("<= 4 CONTROLS · 0 CLUTTER", "#B8421B"),
    )
    _paste_panel(
        canvas,
        shots["palette_hc"],
        (1062, 792, 2072, 1452),
        "4. High-Contrast AAA Mode — >= 7.0:1 <mark> Highlight & 2px Crisp Borders",
        badge=("WCAG AAA >= 7:1", "#246342"),
    )
    canvas.save(out_path, optimize=True)


def build_search_plate_2(
    shots: dict[str, Path],
    toolbar_metrics: list[dict[str, Any]],
    header_results: list[dict[str, Any]],
    report: dict[str, Any],
    out_path: Path,
) -> None:
    canvas = Image.new("RGB", (2100, 1480), "#FAF7F2")
    _draw_header(
        canvas,
        "PR #20 Proof 2 — Formal UI/UX Consistency Matrix (10/10 Surfaces), Progressive Disclosure & Mobile",
        "Verus Theorems 52–56 + Tier A Rust Witnesses + Live Chromium Geometry across ALL 10 Canonical List Surfaces",
        "ZERO CLUTTER · 10/10 SURFACES",
        "#2C436E",
    )
    _paste_panel(
        canvas,
        shots["anti_clutter_hidden"],
        (28, 114, 1038, 710),
        "1. Progressive Disclosure (< 3 items) — Toolbar Hidden Completely (Live 3 -> 2 Auto-Reset Proved)",
        badge=("HIDDEN < 3 ITEMS", "#246342"),
    )
    _paste_panel(
        canvas,
        shots["empty_match_recovery"],
        (1062, 114, 1690, 710),
        "2. Canonical Empty-Match Recovery + 1-Click Reset",
        badge=("1-CLICK RESET", "#B8421B"),
    )
    _paste_panel(
        canvas,
        shots["mobile_search_390"],
        (1712, 114, 2072, 710),
        "3. Mobile 390px Palette",
        badge=("0px OVERFLOW", "#2C436E"),
    )

    tb_rows: list[list[tuple[str, str]]] = []
    for m in toolbar_metrics:
        if not m.get("visible"):
            continue
        tb_rows.append([
            (m["surface"], "#1E1B18"),
            (f"{m['toolbarHeight']:.1f}px", "#246342"),
            (f"{m['primaryControlCount']} / 4", "#246342"),
            (f"{m['minInteractiveH']:.1f}px", "#246342"),
            ("PASS", "#246342"),
        ])
    _draw_table(
        canvas,
        (28, 732, 1038, 1456),
        f"Cross-Surface Universal Toolbar Consistency — {len(tb_rows)}/10 Surfaces (Variance: {report['toolbar_height_variance_px']:.1f}px <= 4px)",
        ["Surface", "Height", "Controls", "Min Fitts", "Verdict"],
        [340, 140, 140, 160, 120],
        tb_rows,
    )

    summary_rows: list[list[tuple[str, str]]] = [
        [("Thm 52: Surprise Shield Non-Interference", "#1E1B18"), ("Blind my_wish even w/ admin reveal", "#534B42"), ("PROVED", "#246342")],
        [("Thm 53: Cross-Group Isolation & 404 Oracle", "#1E1B18"), ("0 Secret Club hits; uniform 404", "#534B42"), ("PROVED", "#246342")],
        [("Thm 54: Disjunctive Facets & Grouping", "#1E1B18"), ("entity/group/status/price buckets exact", "#534B42"), ("PROVED", "#246342")],
        [("Thm 55: Progressive Disclosure & 3->2 Reset", "#1E1B18"), ("Hidden < 3; live 3->2 auto-reset", "#534B42"), ("PROVED", "#246342")],
        [("Thm 55: Desktop Header + Search (6×5)", "#1E1B18"), (f"{len(header_results)}/{len(header_results)} single-row, max {max(h['header_height_px'] for h in header_results):.0f}px", "#534B42"), ("PROVED", "#246342")],
        [("Thm 56: Deep-Links, Focus & Logout Wipe", "#1E1B18"), ("Cross-circle + 50ms focus; full DOM wipe", "#534B42"), ("PROVED", "#246342")],
        [("Thm 56: Standard AA & HC AAA <mark>", "#1E1B18"), (f"std={report['std_mark_contrast']:.2f}:1 · hc={report['hc_mark_contrast']:.2f}:1", "#534B42"), ("PROVED", "#246342")],
        [("Thm 56: 6-Locale Modal + RTL + Mobile 390", "#1E1B18"), ("0 raw keys; badges visible; >= 44px", "#534B42"), ("PROVED", "#246342")],
    ]
    _draw_table(
        canvas,
        (1062, 732, 2072, 1456),
        "Live Formal Proof Summary — Verus SMT + Tier A Rust + Tier B Chromium",
        ["Theorem / Invariant", "Live Evidence", "Status"],
        [430, 420, 120],
        summary_rows,
    )
    canvas.save(out_path, optimize=True)


def run_prover() -> None:
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "theorems": {},
        "toolbars": [],
        "desktop_headers": [],
        "mobile_envelopes": [],
        "console_errors": [],
        "page_errors": [],
        "http_errors": [],
    }
    shots: dict[str, Path] = {}

    with tempfile.TemporaryDirectory(prefix="apfa_search_proof_") as tmp_dir:
        tmp = Path(tmp_dir)
        data_dir = tmp / "data"
        shot_dir = tmp / "shots"
        data_dir.mkdir(parents=True, exist_ok=True)
        shot_dir.mkdir(parents=True, exist_ok=True)

        enable_dave_oauth_persona()
        oauth = MockGoogleOAuthServer().start()
        store = MockStoreServer().start()
        resend = MockResendServer(expected_api_key=EXPECTED_RESEND_KEY).start()
        app = MailRustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
            extra_env={
                "MAIL_PROVIDER": "resend",
                "RESEND_API_KEY": EXPECTED_RESEND_KEY,
                "RESEND_API_BASE_URL": resend.base_url,
                "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
                "MAIL_FROM": EXPECTED_MAIL_FROM,
            },
        ).start()

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)
                try:
                    def api_call(
                        page: Page,
                        method: str,
                        path: str,
                        body: dict[str, Any] | None = None,
                    ) -> tuple[int, Any]:
                        return api_request_json(page, method, f"{app.base_url}{path}", body)

                    def extract_pid(resp_body: dict[str, Any]) -> str:
                        if "present" in resp_body and isinstance(resp_body["present"], dict):
                            return resp_body["present"]["id"]
                        return resp_body["id"]

                    # 1. Sign in Alice, Bob, Carol, Dave
                    alice_ctx = create_context(browser, viewport={"width": 1440, "height": 900})
                    alice = alice_ctx.new_page()
                    alice_err = PageErrorTracker(alice, "alice")
                    sign_in_via_google_oauth(alice, app.base_url, "alice", "Alice Rivera")
                    alice_me = api_call(alice, "GET", "/api/me")[1]
                    cookie_reject = alice.locator("#btn-cookie-reject")
                    if cookie_reject.is_visible():
                        cookie_reject.click()
                        alice.wait_for_timeout(120)

                    bob_ctx = create_context(browser, viewport={"width": 1280, "height": 800})
                    bob = bob_ctx.new_page()
                    sign_in_via_google_oauth(bob, app.base_url, "bob", "Bob Chen")
                    bob_me = api_call(bob, "GET", "/api/me")[1]

                    carol_ctx = create_context(browser, viewport={"width": 1280, "height": 800})
                    carol = carol_ctx.new_page()
                    sign_in_via_google_oauth(carol, app.base_url, "carol", "Carol Patel")

                    dave_ctx = create_context(browser, viewport={"width": 1280, "height": 800})
                    dave = dave_ctx.new_page()
                    sign_in_via_google_oauth(dave, app.base_url, "dave", "Dave Lin")

                    # -----------------------------------------------------------------
                    # Phase A: Anti-Clutter Progressive Disclosure + Live 3 -> 2 Reset
                    # -----------------------------------------------------------------
                    tiny_circle_name = "Tiny Duo Circle"
                    tiny_gid, _tiny_code = create_circle(
                        alice, tiny_circle_name, "Small 2-item list for progressive disclosure proof", "EUR"
                    )

                    # Add 3 personal wishes first to prove live 3 -> 2 deletion auto-reset!
                    tiny_wish_ids: list[str] = []
                    for idx, name in enumerate(["Ceramic Mug", "Wool Scarf", "Brass Bookmark"]):
                        st, body = api_call(
                            alice,
                            "POST",
                            f"/api/groups/{tiny_gid}/presents",
                            {
                                "name": name,
                                "description": f"Cozy gift #{idx + 1}",
                                "url": f"{store.base_url}/item/{idx + 1}",
                                "price_cents": 1800 + idx * 700,
                            },
                        )
                        assert st in (200, 201), f"create tiny wish failed: {st} {body}"
                        tiny_wish_ids.append(extract_pid(body))

                    alice.reload(wait_until="networkidle")
                    alice.select_option("#group-select", tiny_gid)
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                    alice.wait_for_timeout(150)

                    # At 3 items: toolbar MUST be visible; type a filter that leaves 1 item ("Brass")
                    m_three = measure_toolbar_geometry(alice, "#toolbar-my-wishlist", "my-wishlist-3")
                    assert m_three["visible"], "Expected #toolbar-my-wishlist visible at 3 items"
                    alice.fill("#toolbar-my-wishlist .list-toolbar__input", "Brass")
                    alice.wait_for_timeout(160)
                    assert alice.locator("#my-wishlist-grid .present-card").count() == 1

                    # Delete the 3rd wish ("Brass Bookmark") right through the UI -> count drops 3 -> 2!
                    # Progressive disclosure MUST hide toolbar AND auto-reset filter so both remaining cards show!
                    alice.locator('#my-wishlist-grid .present-card button[data-action="delete-present"]').first.click()
                    alice.wait_for_function("() => document.getElementById('modal-confirm-delete')?.open === true")
                    alice.click("#btn-confirm-delete")
                    alice.wait_for_function(
                        "() => document.querySelectorAll('#my-wishlist-grid .present-card').length === 2",
                        timeout=10000,
                    )
                    alice.wait_for_timeout(150)
                    m_two = measure_toolbar_geometry(alice, "#toolbar-my-wishlist", "my-wishlist")
                    assert not m_two["visible"], (
                        "Theorem 55 Live 3->2 Auto-Reset FAILED: toolbar still visible with 2 items!"
                    )
                    assert alice.locator("#my-wishlist-grid .list-empty-match").count() == 0, (
                        "Theorem 55 Live 3->2 Auto-Reset FAILED: stale hidden filter trapped user in empty match!"
                    )
                    report["theorems"]["thm55_live_3_to_2_deletion_auto_reset"] = True

                    # Verify subgroup & others toolbars are strictly HIDDEN when < 3 items
                    m_sg_empty = measure_toolbar_geometry(
                        alice, "#toolbar-my-subgroup-wishlist", "my-subgroup-wishlist"
                    )
                    assert not m_sg_empty["visible"], "my-subgroup-wishlist visible with 0 items!"
                    open_tab(alice, "tab-others-wishlists")
                    m_oth = measure_toolbar_geometry(alice, "#toolbar-others-wishlists", "others-wishlists")
                    assert not m_oth["visible"], "others-wishlists visible with 0 items!"

                    open_tab(alice, "tab-my-wishlist")
                    # Scroll the 2-item list region into view and capture directly (without resetting scroll to 0)
                    alice.evaluate(
                        """() => {
                            const sec = document.querySelector('#panel-my-wishlist .list-region');
                            if (sec) sec.scrollIntoView({ behavior: 'instant', block: 'start' });
                        }"""
                    )
                    alice.wait_for_timeout(150)
                    shots["anti_clutter_hidden"] = shot_dir / "anti_clutter_hidden.png"
                    alice.screenshot(path=str(shots["anti_clutter_hidden"]), full_page=False)
                    report["theorems"]["thm55_progressive_disclosure_hidden_under_3"] = True

                    # -----------------------------------------------------------------
                    # Phase B: Seed Rich Multi-Circle Dataset (+ Unauthorized Circle)
                    #          Populating ALL 10/10 Canonical List Surfaces (>= 3 items)
                    # -----------------------------------------------------------------
                    main_circle_name = "Winter Solstice Circle"
                    st_g, body_g = api_call(
                        alice,
                        "POST",
                        "/api/groups",
                        {
                            "name": main_circle_name,
                            "description": "Family holiday exchange with full search coverage",
                            "currency": "EUR",
                        },
                    )
                    assert st_g in (200, 201), f"create main circle failed: {st_g} {body_g}"
                    main_gid = body_g["group"]["id"]
                    code_main = body_g["group"]["invite_code"]
                    join_circle_by_code(bob, code_main, main_circle_name)
                    join_circle_by_code(carol, code_main, main_circle_name)
                    join_circle_by_code(dave, code_main, main_circle_name)

                    # Bob creates an unauthorized circle Alice is NOT a member of (Theorem 53)
                    st_sg, body_sg = api_call(
                        bob,
                        "POST",
                        "/api/groups",
                        {
                            "name": "Secret Club",
                            "description": "Unauthorized circle that Alice must never see",
                            "currency": "EUR",
                        },
                    )
                    assert st_sg in (200, 201), f"create secret circle failed: {st_sg} {body_sg}"
                    secret_gid = body_sg["group"]["id"]
                    st, body = api_call(
                        bob,
                        "POST",
                        f"/api/groups/{secret_gid}/presents",
                        {
                            "name": "Classified Espresso Vault",
                            "description": "Top secret item for Theorem 53 cross-group isolation",
                            "url": f"{store.base_url}/secret",
                            "price_cents": 9900,
                        },
                    )
                    assert st in (200, 201), f"create secret wish failed: {st} {body}"

                    # Create 3 families/subgroups in Winter Solstice Circle
                    alice.reload(wait_until="networkidle")
                    alice.select_option("#group-select", main_gid)
                    open_tab(alice, "tab-people-families")
                    for fam, desc in [
                        ("Casa Sol", "Alice's household"),
                        ("Team Nord", "Bob's household"),
                        ("Studio Blau", "Carol & Dave"),
                    ]:
                        create_subgroup_ui(alice, fam, desc)

                    st, group_detail = api_call(alice, "GET", f"/api/groups/{main_gid}")
                    assert st == 200, f"GET group failed: {st} {group_detail}"
                    subgroups = group_detail["group"]["subgroups"]
                    assert len(subgroups) >= 3
                    casa_sol_id = next(sg["id"] for sg in subgroups if sg["name"] == "Casa Sol")
                    team_nord_id = next(sg["id"] for sg in subgroups if sg["name"] == "Team Nord")
                    studio_blau_id = next(sg["id"] for sg in subgroups if sg["name"] == "Studio Blau")

                    # Assign Alice to Casa Sol, Bob to Team Nord (leaving Studio Blau empty + Carol/Dave unassigned
                    # so Group Status Missing Actions has >= 3 actionable items!)
                    for uid, sg_id in [
                        (alice_me["id"], casa_sol_id),
                        (bob_me["id"], team_nord_id),
                    ]:
                        st, body = api_call(
                            alice,
                            "PUT",
                            f"/api/groups/{main_gid}/subgroups/assign",
                            {
                                "target_kind": "account_user",
                                "target_id": uid,
                                "subgroup_id": sg_id,
                            },
                        )
                        assert st == 200, f"assign subgroup failed: {st} {body}"

                    # Add 1 managed person (Leo Rivera, 0 wishes) + 1 pending member (Pending Zoe)
                    # -> gives person & pending-member deep-link targets + >= 3 missing actions!
                    st, mp_body = api_call(
                        alice,
                        "POST",
                        f"/api/groups/{main_gid}/managed-persons",
                        {
                            "name": "Leo Rivera",
                            "notes": "Loves trains and wooden puzzles",
                            "is_minor": True,
                            "parental_consent_attested": True,
                            "subgroup_id": casa_sol_id,
                        },
                    )
                    assert st in (200, 201), f"create managed person failed: {st} {mp_body}"

                    st, pm_body = api_call(
                        alice,
                        "POST",
                        f"/api/groups/{main_gid}/members",
                        {
                            "name": "Pending Zoe",
                            "email": "zoe@example.test",
                            "subgroup_id": team_nord_id,
                            "is_admin": False,
                            "send_invite_email": False,
                        },
                    )
                    assert st in (200, 201), f"create pending member failed: {st} {pm_body}"

                    st, group_detail_2 = api_call(alice, "GET", f"/api/groups/{main_gid}")
                    assert st == 200
                    leo_person_id = next(
                        mp["id"]
                        for mp in group_detail_2["group"]["managed_persons"]
                        if mp["name"] == "Leo Rivera"
                    )
                    pending_zoe_id = next(
                        pm["id"]
                        for pm in group_detail_2["group"]["pending_members"]
                        if pm["email"] == "zoe@example.test"
                    )

                    # Set per-family private budgets across all 3 families so Surface 5 (budget-subgroups) >= 3!
                    st, bud_body = api_call(
                        alice,
                        "PUT",
                        f"/api/groups/{main_gid}/my-budget",
                        {
                            "total_budget_cents": 35000,
                            "subgroup_budgets": {
                                casa_sol_id: 12000,
                                team_nord_id: 15000,
                                studio_blau_id: 8000,
                            },
                        },
                    )
                    assert st == 200, f"set budgets failed: {st} {bud_body}"

                    # Add 4 personal wishes for Alice (including XSS canary + diacritics!)
                    xss_title = "<img src=x onerror=window.__xss=1> Espresso Machine"
                    alice_wishes = [
                        (xss_title, "Café crème brewer with stainless boiler", 12500),
                        ("Cast Iron Skillet", "Pre-seasoned Dutch cooking pan", 4500),
                        ("Linen Apron", "Handmade kitchen textile", 2800),
                        ("Nordic Wool Blanket", "Warm merino throw for winter nights", 8500),
                    ]
                    alice_wish_ids: list[str] = []
                    for idx, (name, desc, price) in enumerate(alice_wishes):
                        st, body = api_call(
                            alice,
                            "POST",
                            f"/api/groups/{main_gid}/presents",
                            {
                                "name": name,
                                "description": desc,
                                "url": f"{store.base_url}/alice/{idx}",
                                "price_cents": price,
                            },
                        )
                        assert st in (200, 201), f"create alice wish failed: {st} {body}"
                        alice_wish_ids.append(extract_pid(body))

                    # Add 3 subgroup wishes for Casa Sol (Alice is recipient!)
                    sg_wish_ids: list[str] = []
                    for idx, (name, price) in enumerate([
                        ("Board Game Collection", 4200),
                        ("Family Waffle Maker", 6500),
                        ("Porcelain Teapot Set", 5400),
                    ]):
                        st, body = api_call(
                            alice,
                            "POST",
                            f"/api/groups/{main_gid}/presents",
                            {
                                "name": name,
                                "description": f"Shared family wish #{idx + 1}",
                                "url": f"{store.base_url}/casa/{idx}",
                                "price_cents": price,
                                "target_kind": "subgroup",
                                "target_id": casa_sol_id,
                            },
                        )
                        assert st in (200, 201), f"create subgroup wish failed: {st} {body}"
                        sg_wish_ids.append(extract_pid(body))

                    # Add 5 wishes by Bob, Carol, Dave so Others' Wishlists & Buying have >= 3 items
                    other_wishes_ids: list[str] = []
                    for page_actor, items in [
                        (bob, [
                            ("Mechanical Keyboard", "Tactile switches for coding", 11000),
                            ("Pour-Over Kettle", "Gooseneck matte black kettle", 5900),
                        ]),
                        (carol, [
                            ("Botanical Watercolor Set", "24 pigment half-pans", 3400),
                            ("Espresso Tamper", "Calibrated 58mm walnut tamper", 2900),
                        ]),
                        (dave, [
                            ("Trail Running Headlamp", "USB-C rechargeable 500 lumens", 4900),
                        ]),
                    ]:
                        for name, desc, price in items:
                            st, body = api_call(
                                page_actor,
                                "POST",
                                f"/api/groups/{main_gid}/presents",
                                {
                                    "name": name,
                                    "description": desc,
                                    "url": f"{store.base_url}/other/{name.lower().replace(' ', '-')}",
                                    "price_cents": price,
                                },
                            )
                            assert st in (200, 201), f"create other wish failed: {st} {body}"
                            other_wishes_ids.append(extract_pid(body))

                    # Bob claims & purchases Alice's personal Espresso wish + subgroup wish (Theorem 52 test!)
                    st, body = api_call(bob, "POST", f"/api/groups/{main_gid}/presents/{alice_wish_ids[0]}/claim", {})
                    assert st == 200, f"bob claim failed: {st} {body}"
                    st, body = api_call(
                        bob, "POST", f"/api/groups/{main_gid}/presents/{alice_wish_ids[0]}/purchase", {"purchased": True}
                    )
                    assert st == 200, f"bob purchase failed: {st} {body}"
                    st, body = api_call(bob, "POST", f"/api/groups/{main_gid}/presents/{sg_wish_ids[0]}/claim", {})
                    assert st == 200, f"bob subgroup claim failed: {st} {body}"

                    # Alice claims 3 others' wishes (purchasing 1) so My Buying has >= 3 items
                    for idx in range(3):
                        st, body = api_call(
                            alice,
                            "POST",
                            f"/api/groups/{main_gid}/presents/{other_wishes_ids[idx]}/claim",
                            {},
                        )
                        assert st == 200, f"alice claim failed: {st} {body}"
                    st, body = api_call(
                        alice,
                        "POST",
                        f"/api/groups/{main_gid}/presents/{other_wishes_ids[0]}/purchase",
                        {"purchased": True},
                    )
                    assert st == 200, f"alice purchase failed: {st} {body}"

                    # Enable admin_reveal_own_claims on Alice to prove Theorem 52 STILL keeps search blind!
                    st, body = api_call(
                        alice,
                        "PUT",
                        f"/api/groups/{main_gid}/admin/surprise-shield",
                        {"reveal_own_claims": True},
                    )
                    assert st == 200, f"admin reveal toggle failed: {st} {body}"

                    # Seed >= 3 Mail Activity entries for Alice so Surface 10 (mail-activity) >= 3!
                    for _ in range(2):
                        st_m, body_m = api_call(alice, "POST", "/api/mail/test", {})
                        assert st_m == 200, f"send test email failed: {st_m} {body_m}"
                    st_m, body_m = api_call(
                        alice,
                        "POST",
                        f"/api/groups/{main_gid}/mail/shopping-list",
                        {},
                    )
                    assert st_m == 200, f"send shopping list email failed: {st_m} {body_m}"

                    # Reload Alice and select Winter Solstice Circle
                    alice.reload(wait_until="networkidle")
                    alice.select_option("#group-select", main_gid)
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                    alice.wait_for_timeout(200)

                    # -----------------------------------------------------------------
                    # Phase C: Theorem 52, 53, 54 API + UI Live Global Search Proofs
                    # -----------------------------------------------------------------
                    # 1. Theorem 53: Uniform 404 for unauthorized vs nonexistent group_id
                    st_unauth, body_unauth = api_call(alice, "GET", f"/api/search?group_id={secret_gid}")
                    st_missing, body_missing = api_call(
                        alice, "GET", "/api/search?group_id=00000000-0000-0000-0000-000000000000"
                    )
                    assert st_unauth == 404 and st_missing == 404, f"Expected uniform 404: {st_unauth} vs {st_missing}"
                    assert body_unauth == body_missing, "Theorem 53 FAILED: unauthorized vs missing group error differed"

                    # 2. Theorem 52 & 54: Full cross-circle API search invariant check
                    st_all, search_all = api_call(alice, "GET", "/api/search")
                    assert st_all == 200
                    assert all(r["group_id"] != secret_gid for r in search_all["results"]), (
                        "Theorem 53 FAILED: Secret Club item leaked!"
                    )
                    assert all(gf["group_id"] != secret_gid for gf in search_all["facets"]["by_group"]), (
                        "Theorem 53 FAILED: Secret Club facet leaked!"
                    )
                    by_e = {e["entity_kind"]: e["count"] for e in search_all["facets"]["by_entity"]}
                    entity_sum = sum(by_e.values())
                    assert entity_sum == search_all["total_matches"], (
                        f"Theorem 54 FAILED: entity facet sum {entity_sum} != total_matches {search_all['total_matches']}"
                    )
                    group_sum = sum(g["count"] for g in search_all["facets"]["by_group"])
                    assert group_sum == search_all["total_matches"], (
                        f"Theorem 54 FAILED: group facet sum {group_sum} != total_matches {search_all['total_matches']}"
                    )
                    by_st = {s["status"]: s["count"] for s in search_all["facets"]["by_status"]}
                    status_sum = sum(by_st.values())
                    non_rec_wishes = by_e.get("other_wish", 0) + by_e.get("buying", 0)
                    assert status_sum == non_rec_wishes, (
                        f"Theorem 54 FAILED: status facet sum {status_sum} != other_wish+buying {non_rec_wishes}"
                    )
                    by_pb = {b["bucket"]: b["count"] for b in search_all["facets"]["price_buckets"]}
                    price_bucket_sum = sum(by_pb.values())
                    all_wishes = by_e.get("my_wish", 0) + by_e.get("other_wish", 0) + by_e.get("buying", 0)
                    assert price_bucket_sum == all_wishes, (
                        f"Theorem 54 FAILED: price_buckets sum {price_bucket_sum} != all_wishes {all_wishes}"
                    )
                    for item in search_all["results"]:
                        if item["entity_kind"] == "my_wish":
                            assert "claim_status" not in item, f"Theorem 52 FAILED: claim_status leaked: {item}"
                            assert "claimed_by_me" not in item, f"Theorem 52 FAILED: claimed_by_me leaked: {item}"
                            assert "purchased" not in item, f"Theorem 52 FAILED: purchased leaked: {item}"
                    st_pur, search_pur = api_call(alice, "GET", "/api/search?q=espresso&status=purchased")
                    assert st_pur == 200
                    assert all(r["entity_kind"] != "my_wish" for r in search_pur["results"]), (
                        f"Theorem 52 FAILED: status=purchased returned recipient my_wish: {search_pur['results']}"
                    )
                    report["theorems"]["thm52_surprise_shield_blind_even_admin_reveal"] = True
                    report["theorems"]["thm53_cross_group_isolation_and_uniform_404"] = True
                    report["theorems"]["thm54_facet_conservation"] = {
                        "total_matches": search_all["total_matches"],
                        "entity_sum": entity_sum,
                        "group_sum": group_sum,
                        "status_sum": status_sum,
                        "non_recipient_wishes": non_rec_wishes,
                        "price_bucket_sum": price_bucket_sum,
                        "all_wishes": all_wishes,
                    }

                    # 3. WCAG 2.1.4: Bare '/' MUST NOT hijack focus inside text inputs OR outside inputs;
                    # Ctrl+Shift+K must not hijack DevTools/browser shortcuts; Ctrl+K opens cleanly.
                    my_search_input = alice.locator("#toolbar-my-wishlist .list-toolbar__input")
                    my_search_input.click()
                    alice.keyboard.type("a/b")
                    assert not alice.locator("#modal-global-search").evaluate("el => el.open"), (
                        "Keyboard bug: '/' opened global search while focused inside text input!"
                    )
                    my_search_input.fill("")
                    alice.locator("#active-group-name").click()
                    alice.wait_for_timeout(100)
                    alice.keyboard.press("/")
                    alice.wait_for_timeout(120)
                    assert not alice.locator("#modal-global-search").evaluate("el => el.open"), (
                        "WCAG 2.1.4 violation: bare '/' single-character shortcut opened global search!"
                    )
                    alice.keyboard.press("Control+Shift+k")
                    alice.wait_for_timeout(120)
                    assert not alice.locator("#modal-global-search").evaluate("el => el.open"), (
                        "Keyboard bug: Ctrl+Shift+K opened global search!"
                    )
                    report["theorems"]["thm56_wcag214_no_bare_slash_shortcut"] = True

                    # 4. Open via #btn-global-search -> Escape MUST return focus to #btn-global-search!
                    alice.click("#btn-global-search")
                    alice.wait_for_function("() => document.getElementById('modal-global-search')?.open === true")
                    alice.keyboard.press("Escape")
                    alice.wait_for_function("() => !document.getElementById('modal-global-search')?.open")
                    alice.wait_for_timeout(80)
                    returned_id = alice.evaluate("() => document.activeElement?.id || ''")
                    assert returned_id == "btn-global-search", (
                        f"A11y focus restoration FAILED: Escape focused '{returned_id}' instead of 'btn-global-search'"
                    )
                    report["theorems"]["thm56_escape_focus_restoration"] = True

                    # 5. Open Global Search via Ctrl+K, test entity pill focus preservation + status-wrap hide on my_wish
                    alice.keyboard.press("Control+k")
                    alice.wait_for_function("() => document.getElementById('modal-global-search')?.open === true")
                    alice.wait_for_selector("#global-search-results .search-result-item", timeout=10000)

                    my_wish_pill = alice.locator('#global-search-entity-facets button[data-search-entity="my_wish"]')
                    my_wish_pill.focus()
                    with alice.expect_response(lambda r: "/api/search" in r.url and "entity=my_wish" in r.url and r.status == 200):
                        my_wish_pill.click()
                    alice.wait_for_function("() => !document.getElementById('global-search-results')?.classList.contains('is-loading')")
                    pill_check = alice.evaluate(
                        """() => {
                            const active = document.activeElement;
                            const statusWrap = document.getElementById('global-search-status-wrap');
                            const otherPill = document.querySelector('#global-search-entity-facets button[data-search-entity="other_wish"] .filter-pill__count');
                            return {
                                focusedEntity: active?.dataset?.searchEntity || null,
                                statusWrapHidden: Boolean(statusWrap?.hidden),
                                otherWishDisjunctiveCount: otherPill?.textContent?.trim() || '0',
                            };
                        }"""
                    )
                    assert pill_check["focusedEntity"] == "my_wish", (
                        f"Entity pill focus preservation FAILED: {pill_check}"
                    )
                    assert pill_check["statusWrapHidden"], (
                        f"Surprise Shield UX FAILED: status filter must hide on my_wish: {pill_check}"
                    )
                    assert pill_check["otherWishDisjunctiveCount"] != "0", (
                        f"Disjunctive facet UI FAILED: other_wish count collapsed to 0: {pill_check}"
                    )
                    report["theorems"]["thm56_entity_pill_focus_and_blind_status_hide"] = pill_check

                    # Exercise #global-search-scope, #global-search-status, and #global-search-group-by UI controls
                    with alice.expect_response(lambda r: "/api/search" in r.url and r.status == 200):
                        alice.locator('#global-search-entity-facets button[data-search-entity="all"]').click()
                    alice.wait_for_function("() => !document.getElementById('global-search-results')?.classList.contains('is-loading')")
                    with alice.expect_response(lambda r: "/api/search" in r.url and f"group_id={main_gid}" in r.url and r.status == 200):
                        alice.select_option("#global-search-scope", main_gid)
                    with alice.expect_response(lambda r: "/api/search" in r.url and "status=available" in r.url and r.status == 200):
                        alice.select_option("#global-search-status", "available")
                    with alice.expect_response(lambda r: "/api/search" in r.url and "group_by=group" in r.url and r.status == 200):
                        alice.select_option("#global-search-group-by", "group")
                    with alice.expect_response(lambda r: "/api/search" in r.url and r.status == 200):
                        alice.click("#btn-global-search-reset")
                    alice.wait_for_function("() => !document.getElementById('global-search-results')?.classList.contains('is-loading')")
                    report["theorems"]["thm54_palette_scope_status_groupby_controls"] = True

                    # Search "Espresso" with deterministic response wait (XSS canary + Standard & HC <mark> contrast)
                    with alice.expect_response(lambda r: "/api/search" in r.url and "q=Espresso" in r.url and r.status == 200):
                        alice.fill("#global-search-input", "Espresso")
                    alice.wait_for_function(
                        "() => !document.getElementById('global-search-results')?.classList.contains('is-loading') && document.querySelectorAll('#global-search-results mark.search-mark').length >= 2",
                        timeout=10000,
                    )

                    xss_check = alice.evaluate(
                        """(expectedTitle) => {
                            const xssFired = typeof window.__xss !== 'undefined';
                            const cards = Array.from(document.querySelectorAll('#global-search-results .search-result-item'));
                            const injectedImgs = document.querySelectorAll('#global-search-results .search-result-item__title img').length;
                            const marks = document.querySelectorAll('#global-search-results mark.search-mark').length;
                            const titles = cards.map((c) => c.querySelector('.search-result-item__title')?.textContent || '');
                            return {
                                xssFired,
                                injectedImgs,
                                marks,
                                count: cards.length,
                                exactCanaryMatch: titles.includes(expectedTitle),
                                titles,
                            };
                        }""",
                        xss_title,
                    )
                    assert not xss_check["xssFired"], "Theorem 56 XSS FAILED: window.__xss executed!"
                    assert xss_check["injectedImgs"] == 0, "Theorem 56 XSS FAILED: <img> injected in title!"
                    assert xss_check["marks"] >= 2, f"Theorem 56 Highlight FAILED: {xss_check}"
                    assert xss_check["exactCanaryMatch"], f"Theorem 56 Text Conservation FAILED: {xss_check}"
                    report["theorems"]["thm56_xss_canary_and_highlight_conservation"] = xss_check

                    # Verify UTF-16 astral/non-BMP highlight ranges & Rust/JS folding parity directly in Chromium
                    unicode_hl = alice.evaluate(
                        """async () => {
                            const mod = await import('/js/list_tools.js');
                            const astralText = '𝐋𝐄𝐆𝐎 Star Wars';
                            const astralRanges = mod.computeHighlightRanges(astralText, 'star');
                            const astralSlice = astralRanges.map(([s, e]) => astralText.slice(s, e));
                            const nordicText = 'Søren Işık Col·legi';
                            const nordicRanges = mod.computeHighlightRanges(nordicText, 'soren isik collegi');
                            const nordicSlices = nordicRanges.map(([s, e]) => nordicText.slice(s, e));
                            return { astralRanges, astralSlice, nordicSlices };
                        }"""
                    )
                    assert unicode_hl["astralSlice"] == ["Star"], f"UTF-16 astral highlight FAILED: {unicode_hl}"
                    assert unicode_hl["nordicSlices"] == ["Søren", "Işık", "Col·legi"], f"Rust/JS folding parity FAILED: {unicode_hl}"
                    report["theorems"]["thm56_astral_utf16_and_folding_parity"] = unicode_hl

                    # Standard AA contrast proof on live <mark class="search-mark"> (>= 4.5:1)
                    std_mark_info = measure_contrast(alice, "#global-search-results mark.search-mark", "std-search-mark")
                    std_mark_ratio = float(std_mark_info["contrast_ratio"])
                    assert std_mark_ratio >= 4.5, (
                        f"Theorem 56 Standard AA FAILED: <mark.search-mark> contrast {std_mark_ratio:.2f}:1 < 4.5:1"
                    )
                    report["std_mark_contrast"] = round(std_mark_ratio, 2)

                    check_no_i18n_leaks(alice, "global-search-en", "en")
                    shots["palette_en"] = shot_dir / "palette_en.png"
                    take_clean_screenshot(alice, shots["palette_en"], full_page=False)

                    # High-Contrast AAA contrast proof on live <mark class="search-mark"> (>= 7.0:1)
                    alice.evaluate("() => document.documentElement.setAttribute('data-contrast', 'high')")
                    alice.wait_for_timeout(150)
                    hc_mark_info = measure_contrast(alice, "#global-search-results mark.search-mark", "hc-search-mark")
                    hc_mark_ratio = float(hc_mark_info["contrast_ratio"])
                    assert hc_mark_ratio >= 7.0, (
                        f"Theorem 56 AAA FAILED: HC <mark.search-mark> contrast {hc_mark_ratio:.2f}:1 < 7.0:1 ({hc_mark_info})"
                    )
                    report["hc_mark_contrast"] = round(hc_mark_ratio, 2)
                    shots["palette_hc"] = shot_dir / "palette_hc.png"
                    take_clean_screenshot(alice, shots["palette_hc"], full_page=False)
                    alice.evaluate("() => document.documentElement.removeAttribute('data-contrast')")
                    alice.wait_for_timeout(120)

                    # 6. Cross-Circle Deep-Link + 50ms Zero-Focus-Theft Proof!
                    # Currently on Winter Solstice Circle; search "Ceramic Mug" (lives in Tiny Duo Circle!)
                    with alice.expect_response(lambda r: "/api/search" in r.url and "Ceramic" in r.url and r.status == 200):
                        alice.fill("#global-search-input", "Ceramic Mug")
                    alice.wait_for_function(
                        "() => !document.getElementById('global-search-results')?.classList.contains('is-loading') && document.querySelector('#global-search-results .search-result-item__title')?.textContent?.includes('Ceramic Mug')",
                        timeout=10000,
                    )
                    alice.focus("#global-search-input")
                    alice.keyboard.press("ArrowDown")
                    active_id = alice.get_attribute("#global-search-input", "aria-activedescendant")
                    assert active_id, "Keyboard a11y FAILED: ArrowDown did not set aria-activedescendant"
                    alice.keyboard.press("Enter")
                    alice.wait_for_function("() => !document.getElementById('modal-global-search')?.open")
                    alice.wait_for_function(
                        f"() => document.getElementById('group-select')?.value === '{tiny_gid}'",
                        timeout=10000,
                    )
                    # The group selector changes before encrypted records finish loading.
                    # Start the focus check only once the destination has rendered.
                    alice.wait_for_selector(
                        f'#panel-my-wishlist [data-present-id="{tiny_wish_ids[0]}"]',
                        state="visible",
                        timeout=10000,
                    )
                    # Wait 100ms to prove closeModal() did NOT steal focus back to #btn-global-search!
                    alice.wait_for_timeout(100)
                    deep_check = alice.evaluate(
                        """(expectedPid) => {
                            const active = document.activeElement;
                            const card = document.querySelector(`#panel-my-wishlist [data-present-id="${expectedPid}"]`);
                            return {
                                activeTag: active?.tagName || '',
                                activeId: active?.id || '',
                                activePresentId: active?.dataset?.presentId || '',
                                focusOnCard: Boolean(card && (active === card || card.contains(active))),
                                highlighted: Boolean(card?.classList?.contains('search-target-highlight')),
                            };
                        }""",
                        tiny_wish_ids[0],
                    )
                    assert deep_check["focusOnCard"], (
                        f"Cross-circle deep-link zero-focus-theft FAILED: {deep_check}"
                    )
                    report["theorems"]["thm56_cross_circle_deeplink_and_zero_focus_theft"] = deep_check

                    # Switch back to Winter Solstice Circle before verifying same-circle entity deep-links
                    alice.select_option("#group-select", main_gid)
                    alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=10000)
                    alice.wait_for_timeout(150)

                    # 7. Same-Circle Deep-Links for Own Subgroup (Casa Sol), Other Subgroup (Studio Blau),
                    #    Managed Person (Leo Rivera), and Pending Member (Pending Zoe)
                    for query, entity_pill, expected_tab, selector in [
                        ("Casa Sol", "subgroup", "my-wishlist", "#my-subgroup-wishlist-section"),
                        ("Studio Blau", "subgroup", "others-wishlists", f'#panel-others-wishlists [data-recipient-kind="subgroup"][data-recipient-id="{studio_blau_id}"]'),
                        ("Leo Rivera", "person", "others-wishlists", f'#panel-others-wishlists [data-recipient-kind="managed_person"][data-recipient-id="{leo_person_id}"]'),
                        ("Pending Zoe", "person", "people-families", f'#panel-people-families [data-pending-id="{pending_zoe_id}"]'),
                    ]:
                        with alice.expect_response(lambda r: "/api/search" in r.url and r.status == 200):
                            alice.keyboard.press("Control+k")
                        alice.wait_for_function("() => document.getElementById('modal-global-search')?.open === true")
                        pill_btn = alice.locator(f'#global-search-entity-facets button[data-search-entity="{entity_pill}"]')
                        if pill_btn.get_attribute("aria-pressed") != "true":
                            with alice.expect_response(lambda r: "/api/search" in r.url and f"entity={entity_pill}" in r.url and r.status == 200):
                                pill_btn.click()
                        q_first = query.split()[0]
                        with alice.expect_response(lambda r: "/api/search" in r.url and q_first in r.url and r.status == 200):
                            alice.fill("#global-search-input", query)
                        alice.wait_for_function(
                            "() => !document.getElementById('global-search-results')?.classList.contains('is-loading') && document.querySelectorAll('#global-search-results .search-result-item').length >= 1",
                            timeout=10000,
                        )
                        alice.focus("#global-search-input")
                        alice.keyboard.press("ArrowDown")
                        alice.keyboard.press("Enter")
                        alice.wait_for_function("() => !document.getElementById('modal-global-search')?.open")
                        alice.wait_for_function(
                            f"() => !document.getElementById('panel-{expected_tab}')?.hidden",
                            timeout=10000,
                        )
                        alice.wait_for_timeout(120)
                        found_focus = alice.evaluate(
                            """([tabKey, sel]) => {
                                const panel = document.getElementById('panel-' + tabKey);
                                const target = document.querySelector(sel);
                                const card = target?.closest('article, section:not(.tab-panel), .person-row, .buying-item, #my-subgroup-wishlist-section, #my-wishlist-grid') || target;
                                const active = document.activeElement;
                                return {
                                    panelVisible: Boolean(panel && !panel.hidden),
                                    found: Boolean(card),
                                    focusMatch: Boolean(card && (active === card || card.contains(active))),
                                    activeId: active?.id || '',
                                };
                            }""",
                            [expected_tab, selector],
                        )
                        assert found_focus["panelVisible"] and found_focus["found"] and found_focus["focusMatch"], (
                            f"Deep-link FAILED for {query}: {found_focus}"
                        )
                    report["theorems"]["thm56_entity_deeplinks_subgroup_person_pending"] = True

                    # -----------------------------------------------------------------
                    # Phase D: Theorem 55 Cross-Surface Consistency across ALL 10/10 Surfaces
                    #          in BOTH Standard AND High-Contrast AAA modes!
                    # -----------------------------------------------------------------
                    tab_surfaces_to_measure = [
                        ("tab-my-wishlist", "#toolbar-my-wishlist", "my-wishlist"),
                        ("tab-my-wishlist", "#toolbar-my-subgroup-wishlist", "my-subgroup-wishlist"),
                        ("tab-others-wishlists", "#toolbar-others-wishlists", "others-wishlists"),
                        ("tab-my-buying", "#toolbar-budget-subgroups", "budget-subgroups"),
                        ("tab-my-buying", "#toolbar-my-buying", "my-buying"),
                        ("tab-people-families", "#toolbar-subgroups", "subgroups"),
                        ("tab-people-families", "#toolbar-people", "people"),
                        ("tab-group-status", "#toolbar-status-missing", "status-missing-actions"),
                        ("tab-group-status", "#toolbar-status-subgroups", "status-subgroups"),
                    ]
                    visible_heights: list[float] = []
                    for tab_id, mount_sel, sname in tab_surfaces_to_measure:
                        open_tab(alice, tab_id)
                        alice.wait_for_timeout(150)
                        m = measure_toolbar_geometry(alice, mount_sel, sname)
                        report["toolbars"].append(m)
                        if m["visible"]:
                            visible_heights.append(m["toolbarHeight"])
                        else:
                            raise AssertionError(
                                f"Expected toolbar {sname} to be visible with >= 3 seeded items! "
                                f"m={m}, page_errors={alice_err.page_errors}, console={alice_err.console_errors}"
                            )

                    # Surface 10: Mail Activity inside #modal-mail-settings
                    alice.click("#btn-mail-settings")
                    alice.wait_for_function("() => document.getElementById('modal-mail-settings')?.open === true")
                    alice.wait_for_selector("#toolbar-mail-activity .list-toolbar", timeout=10000)
                    alice.wait_for_timeout(150)
                    m_mail = measure_toolbar_geometry(alice, "#toolbar-mail-activity", "mail-activity")
                    assert m_mail["visible"], "Expected Surface 10 (mail-activity) toolbar visible with >= 3 items!"
                    report["toolbars"].append(m_mail)
                    visible_heights.append(m_mail["toolbarHeight"])
                    alice.keyboard.press("Escape")
                    alice.wait_for_function("() => !document.getElementById('modal-mail-settings')?.open")

                    assert len(visible_heights) == 10, f"Expected 10/10 canonical surfaces, got {len(visible_heights)}"
                    height_variance = round(max(visible_heights) - min(visible_heights), 2)
                    assert height_variance <= 4.0, (
                        f"Theorem 55 Cross-Surface Consistency FAILED: toolbar height variance {height_variance}px > 4px ({visible_heights})"
                    )
                    report["toolbar_height_variance_px"] = height_variance

                    # Verify High-Contrast AAA toolbar height stays <= 64.5px (dual 2px borders -> 60px!)
                    alice.evaluate("() => document.documentElement.setAttribute('data-contrast', 'high')")
                    open_tab(alice, "tab-my-wishlist")
                    alice.wait_for_timeout(120)
                    hc_tb_my = measure_toolbar_geometry(alice, "#toolbar-my-wishlist", "my-wishlist-hc")
                    open_tab(alice, "tab-others-wishlists")
                    alice.wait_for_timeout(120)
                    hc_tb_others = measure_toolbar_geometry(alice, "#toolbar-others-wishlists", "others-wishlists-hc")
                    assert hc_tb_my["visible"] and hc_tb_others["visible"]
                    report["hc_toolbars"] = [hc_tb_my, hc_tb_others]
                    alice.evaluate("() => document.documentElement.removeAttribute('data-contrast')")
                    alice.wait_for_timeout(100)

                    # Verify distinct role="search" landmark labels on My Wishlist (my-wishlist vs my-subgroup-wishlist)
                    open_tab(alice, "tab-my-wishlist")
                    alice.wait_for_timeout(100)
                    search_landmark_labels = alice.evaluate(
                        """() => {
                            const l1 = document.querySelector('#toolbar-my-wishlist [role="search"]')?.getAttribute('aria-label') || '';
                            const l2 = document.querySelector('#toolbar-my-subgroup-wishlist [role="search"]')?.getAttribute('aria-label') || '';
                            return { l1, l2, distinct: Boolean(l1 && l2 && l1 !== l2) };
                        }"""
                    )
                    assert search_landmark_labels["distinct"], (
                        f"WAI-ARIA 1.2 landmark-unique FAILED: duplicate search labels {search_landmark_labels}"
                    )
                    report["theorems"]["thm56_distinct_search_landmarks"] = search_landmark_labels

                    # Verify Zero Double-Toolbar Clutter, Inline Drawer, Escape Close, Active Chips,
                    # Chip Focus Retention, Grouping Partition & Empty-Match Recovery on Others' Wishlists
                    open_tab(alice, "tab-others-wishlists")
                    alice.wait_for_timeout(150)
                    assert alice.locator("#member-filter-bar").evaluate("el => el.hidden"), (
                        "Anti-Clutter FAILED: #member-filter-bar must hide when #toolbar-others-wishlists is visible!"
                    )
                    report["theorems"]["thm55_no_double_toolbar_on_others"] = True

                    # Open Filters drawer -> select status facet -> verify badge & chip -> Escape closes drawer -> remove chip retains focus!
                    filters_btn = alice.locator("#toolbar-others-wishlists .list-toolbar__filters-btn")
                    filters_btn.click()
                    alice.wait_for_selector("#toolbar-others-wishlists .list-toolbar__drawer:not([hidden])")
                    alice.select_option("#lt-facet-others-wishlists-status", "available")
                    alice.wait_for_timeout(150)
                    badge_txt = alice.locator("#toolbar-others-wishlists .list-toolbar__filter-badge").text_content()
                    assert badge_txt and badge_txt.strip() == "1", f"Expected filter badge '1', got '{badge_txt}'"
                    assert alice.locator("#toolbar-others-wishlists .list-toolbar__chip").count() >= 1
                    # Focus inside drawer and press Escape -> drawer closes & focus returns to Filters button
                    alice.focus("#lt-facet-others-wishlists-status")
                    alice.keyboard.press("Escape")
                    alice.wait_for_timeout(100)
                    drawer_esc = alice.evaluate(
                        """() => ({
                            drawerHidden: Boolean(document.querySelector('#toolbar-others-wishlists .list-toolbar__drawer')?.hidden),
                            focusOnBtn: document.activeElement?.classList?.contains('list-toolbar__filters-btn'),
                        })"""
                    )
                    assert drawer_esc["drawerHidden"] and drawer_esc["focusOnBtn"], (
                        f"Drawer Escape a11y FAILED: {drawer_esc}"
                    )
                    # Click chip remove -> focus must stay inside #toolbar-others-wishlists (never lost to body!)
                    alice.locator("#toolbar-others-wishlists .list-toolbar__chip").first.click()
                    alice.wait_for_timeout(120)
                    chip_focus_ok = alice.evaluate(
                        """() => {
                            const tb = document.getElementById('toolbar-others-wishlists');
                            return Boolean(tb && tb.contains(document.activeElement));
                        }"""
                    )
                    assert chip_focus_ok, "Chip removal focus retention FAILED: focus escaped toolbar!"
                    report["theorems"]["thm56_drawer_escape_and_chip_focus_retention"] = True

                    # Switch Group-By to 'status' on Others' Wishlists
                    alice.select_option("#toolbar-others-wishlists .list-toolbar__group-select", "status")
                    alice.wait_for_timeout(150)
                    grouped_count = alice.locator("#others-wishlists-container .present-card").count()
                    group_sections = alice.locator("#others-wishlists-container .list-group-section").count()
                    assert grouped_count >= 4 and group_sections >= 2, (
                        f"Theorem 54 Inline Grouping FAILED: cards={grouped_count}, sections={group_sections}"
                    )
                    shots["list_toolbar_grouped"] = shot_dir / "list_toolbar_grouped.png"
                    take_clean_screenshot(alice, shots["list_toolbar_grouped"], full_page=False)

                    # Type impossible query -> canonical .list-empty-match + 1-click Reset restores cards
                    alice.fill("#toolbar-others-wishlists .list-toolbar__input", "zzzz-nonexistent-query-999")
                    alice.wait_for_timeout(160)
                    assert alice.locator("#others-wishlists-container .list-empty-match").is_visible(), (
                        "Theorem 55 FAILED: canonical .list-empty-match card not shown on zero-match filter"
                    )
                    shots["empty_match_recovery"] = shot_dir / "empty_match_recovery.png"
                    take_clean_screenshot(alice, shots["empty_match_recovery"], full_page=False)
                    alice.click("#others-wishlists-container .list-empty-match button")
                    alice.wait_for_timeout(160)
                    restored_count = alice.locator("#others-wishlists-container .present-card").count()
                    assert restored_count == grouped_count, (
                        f"Theorem 55 Reset FAILED: expected {grouped_count} restored cards, got {restored_count}"
                    )

                    # -----------------------------------------------------------------
                    # Phase E: 6 Locales × 5 Desktop Viewports (30/30, incl. 1560px!) Single-Row Header
                    #          + 6-Locale Open Search Modal Parity + Arabic RTL Mirroring
                    # -----------------------------------------------------------------
                    open_tab(alice, "tab-my-wishlist")
                    extended_desktop_vps = [("1560x900", 1560, 900), *DESKTOP_VIEWPORTS]
                    for vp_label, vw, vh in extended_desktop_vps:
                        alice.set_viewport_size({"width": vw, "height": vh})
                        alice.wait_for_timeout(100)
                        for loc in LOCALES:
                            switch_locale(alice, loc)
                            hdr = verify_single_row_header(alice, loc, vp_label)
                            verify_five_tabs_desktop(alice, loc, vp_label)
                            check_no_i18n_leaks(alice, f"search-header-{vp_label}", loc)
                            report["desktop_headers"].append(hdr)

                    # Open Global Search Modal in ALL 6 locales to verify zero i18n leaks & clean RTL
                    alice.set_viewport_size({"width": 1440, "height": 900})
                    for loc in LOCALES:
                        switch_locale(alice, loc)
                        alice.click("#btn-global-search")
                        alice.wait_for_function("() => document.getElementById('modal-global-search')?.open === true")
                        alice.wait_for_selector("#global-search-results .search-result-item", timeout=10000)
                        if alice.locator("#btn-global-search-reset").is_visible():
                            with alice.expect_response(lambda r: "/api/search" in r.url and r.status == 200):
                                alice.click("#btn-global-search-reset")
                            alice.wait_for_selector("#global-search-results .search-result-item", timeout=10000)
                        check_no_i18n_leaks(alice, f"global-search-modal-{loc}", loc)
                        if loc == "ar":
                            rtl_palette_ok = alice.evaluate(
                                """() => {
                                    const inp = document.getElementById('global-search-input').getBoundingClientRect();
                                    const closeBtn = document.querySelector('#modal-global-search .modal__close').getBoundingClientRect();
                                    const overflow = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
                                    return { dir: document.documentElement.dir, inpLeft: inp.left, closeLeft: closeBtn.left, overflow };
                                }"""
                            )
                            assert rtl_palette_ok["dir"] == "rtl" and rtl_palette_ok["inpLeft"] > rtl_palette_ok["closeLeft"] and rtl_palette_ok["overflow"] == 0, (
                                f"Theorem 56 RTL Palette FAILED: {rtl_palette_ok}"
                            )
                            shots["palette_ar"] = shot_dir / "palette_ar.png"
                            take_clean_screenshot(alice, shots["palette_ar"], full_page=False)
                        alice.keyboard.press("Escape")
                        alice.wait_for_function("() => !document.getElementById('modal-global-search')?.open")
                    report["theorems"]["thm56_six_locale_open_search_modal"] = True

                    # Arabic RTL Inline List Toolbar Mirroring proof
                    switch_locale(alice, "ar")
                    rtl_toolbar_ok = alice.evaluate(
                        """() => {
                            const searchBox = document.querySelector('#toolbar-my-wishlist .list-toolbar__search')?.getBoundingClientRect();
                            const filtersBtn = document.querySelector('#toolbar-my-wishlist .list-toolbar__filters-btn')?.getBoundingClientRect();
                            if (!searchBox || !filtersBtn) return { ok: false, reason: 'missing toolbar controls' };
                            return { ok: searchBox.left > filtersBtn.left, searchLeft: searchBox.left, filtersLeft: filtersBtn.left };
                        }"""
                    )
                    assert rtl_toolbar_ok["ok"], f"Theorem 56 RTL Toolbar Mirroring FAILED: {rtl_toolbar_ok}"

                    # Mobile 390x844 across all 6 locales + open palette on mobile (badges visible + Fitts >= 44px!)
                    alice.set_viewport_size({"width": 390, "height": 844})
                    for loc in LOCALES:
                        switch_locale(alice, loc)
                        env = verify_mobile_390_envelope(alice, loc)
                        check_no_i18n_leaks(alice, "mobile-390-search", loc)
                        report["mobile_envelopes"].append(env)

                    switch_locale(alice, "en")
                    alice.click("#btn-global-search")
                    alice.wait_for_function("() => document.getElementById('modal-global-search')?.open === true")
                    alice.wait_for_selector("#global-search-results .search-result-item", timeout=10000)
                    if alice.locator("#btn-global-search-reset").is_visible():
                        with alice.expect_response(lambda r: "/api/search" in r.url and r.status == 200):
                            alice.click("#btn-global-search-reset")
                        alice.wait_for_selector("#global-search-results .search-result-item", timeout=10000)
                    assert_no_horizontal_overflow(alice, "mobile-390-palette-open")
                    mobile_palette_check = alice.evaluate(
                        """() => {
                            const badges = Array.from(document.querySelectorAll('#global-search-results .search-result-item__badges'))
                                .filter((b) => {
                                    const cs = window.getComputedStyle(b);
                                    const r = b.getBoundingClientRect();
                                    return cs.display !== 'none' && r.width > 0 && r.height > 0;
                                });
                            const controls = Array.from(document.querySelectorAll('#modal-global-search button, #modal-global-search select, #modal-global-search input'))
                                .filter((el) => {
                                    const cs = window.getComputedStyle(el);
                                    const r = el.getBoundingClientRect();
                                    return !el.hidden && cs.display !== 'none' && r.width > 0 && r.height > 0;
                                });
                            const minH = controls.length ? Math.min(...controls.map((el) => el.getBoundingClientRect().height)) : 0;
                            return { visibleBadgeContainers: badges.length, controlCount: controls.length, minControlH: Math.round(minH * 10) / 10 };
                        }"""
                    )
                    assert mobile_palette_check["visibleBadgeContainers"] >= 1, (
                        f"Mobile 390px UX FAILED: status/price badges hidden on mobile: {mobile_palette_check}"
                    )
                    assert mobile_palette_check["minControlH"] >= 43.5, (
                        f"Mobile 390px Fitts FAILED: min control height {mobile_palette_check['minControlH']}px < 44px"
                    )
                    report["theorems"]["thm56_mobile_390_badges_and_fitts"] = mobile_palette_check
                    shots["mobile_search_390"] = shot_dir / "mobile_search_390.png"
                    take_clean_screenshot(alice, shots["mobile_search_390"], full_page=False)
                    alice.keyboard.press("Escape")
                    alice.wait_for_function("() => !document.getElementById('modal-global-search')?.open")

                    # Logout Complete DOM Wipe Proof (Zero PII/Surprise-Shield residue across search modal,
                    # all 10 list toolbars, shopping list, people, mail activity, and invite code!)
                    alice.set_viewport_size({"width": 1440, "height": 900})
                    alice.click("#btn-logout")
                    alice.wait_for_selector("#auth-view:not([hidden])", timeout=10000)
                    alice.wait_for_timeout(120)
                    logout_clean = alice.evaluate(
                        """() => ({
                            inputVal: document.getElementById('global-search-input')?.value || '',
                            resultsChildren: document.getElementById('global-search-results')?.children?.length || 0,
                            facetsChildren: document.getElementById('global-search-entity-facets')?.children?.length || 0,
                            countText: document.getElementById('global-search-count')?.textContent || '',
                            buyingChildren: document.getElementById('my-buying-list')?.children?.length || 0,
                            peopleChildren: document.getElementById('people-list')?.children?.length || 0,
                            mailActivityChildren: document.getElementById('mail-activity-list')?.children?.length || 0,
                            inviteCode: document.getElementById('group-invite-code')?.textContent || '',
                            mountedToolbars: document.querySelectorAll('.list-toolbar').length,
                            mailModalOpen: Boolean(document.getElementById('modal-mail-settings')?.open),
                        })"""
                    )
                    assert (
                        logout_clean["inputVal"] == ""
                        and logout_clean["resultsChildren"] == 0
                        and logout_clean["facetsChildren"] == 0
                        and logout_clean["countText"] == ""
                        and logout_clean["buyingChildren"] == 0
                        and logout_clean["peopleChildren"] == 0
                        and logout_clean["mailActivityChildren"] == 0
                        and logout_clean["inviteCode"] == ""
                        and logout_clean["mountedToolbars"] == 0
                        and not logout_clean["mailModalOpen"]
                    ), f"Privacy Logout Wipe FAILED: stale DOM remained after logout: {logout_clean}"
                    report["theorems"]["thm52_logout_search_dom_wipe"] = logout_clean

                    # Strict zero-error assertion (no blanket 404 console suppression!)
                    unexpected_assets = [
                        e for e in alice_err.failed_assets
                        if not ("404" in e and "/api/search?group_id=" in e)
                    ]
                    unexpected_console = list(alice_err.console_errors)
                    report["console_errors"] = unexpected_console
                    report["page_errors"] = list(alice_err.page_errors)
                    report["http_errors"] = unexpected_assets
                    assert not unexpected_console, f"Console errors: {unexpected_console}"
                    assert not alice_err.page_errors, f"Page errors: {alice_err.page_errors}"
                    assert not unexpected_assets, f"Unexpected failed assets: {unexpected_assets}"

                    # Emit visual proof plates & machine-readable report (PR #20)
                    report["pr_number"] = 20
                    plate1 = PROOFS_DIR / "pr20_search_global_and_facets.png"
                    plate2 = PROOFS_DIR / "pr20_ux_consistency_matrix.png"
                    report_path = PROOFS_DIR / "pr20_search_formal_report.json"

                    build_search_plate_1(shots, plate1)
                    build_search_plate_2(shots, report["toolbars"], report["desktop_headers"], report, plate2)
                    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

                    print(
                        f"PASS: All live Chromium search & UI/UX consistency proofs verified!\n"
                        f"  - Desktop headers: {len(report['desktop_headers'])}/{len(report['desktop_headers'])} single-row PASS\n"
                        f"  - Mobile 390px:    {len(report['mobile_envelopes'])}/6 PASS\n"
                        f"  - Toolbars:        {len(report['toolbars'])}/10 surfaces, height variance={report['toolbar_height_variance_px']}px <= 4px\n"
                        f"  - HC AAA toolbars: {[m['toolbarHeight'] for m in report['hc_toolbars']]} <= 64.5px\n"
                        f"  - Std/HC <mark>:   {report['std_mark_contrast']}:1 (>= 4.5:1) / {report['hc_mark_contrast']}:1 (>= 7.0:1)\n"
                        f"  - Proof Plate 1:   {plate1}\n"
                        f"  - Proof Plate 2:   {plate2}\n"
                        f"  - JSON Report:     {report_path}"
                    )
                finally:
                    browser.close()
        finally:
            app.stop()
            resend.stop()
            store.stop()
            oauth.stop()


if __name__ == "__main__":
    try:
        run_prover()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
