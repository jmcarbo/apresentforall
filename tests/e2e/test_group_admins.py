"""
Comprehensive Playwright E2E Test Suite for PR #7:
Group Admins & Admin Hide/Unhide Own Bought Presents.

Exercises the REAL compiled Rust server against:
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (Alice, Bob, Carol + Dave)
  - Local Boutique Product Store Server (`mock_store_server.py`)
  - Real plain-file JSON persistence (`data/groups/<id>.json`) + full hard server restart
  - Four independent user browser contexts:
      * Alice Rivera (Creator / Admin)
      * Bob Chen (Member -> Promoted Co-Admin -> Demoted back to Member)
      * Carol Patel (Existing User -> Added Directly by Co-Admin -> Buyer)
      * Dave Lin (Pending Member Pre-Added as Admin -> Auto-Joins on First Google Sign-In)

Verifies all 10 end-to-end scenarios:
  1. Creator Auto-Admin & Initial Surprise Shield Hidden
  2. Non-Admin Member Strict Guards (Bob before promotion: UI + 6 direct API 403s)
  3. Creator Promotes Bob to Group Admin + Creator Demotion Rejected (400) + Non-Creator Delete 403
  4. Co-Admin (Bob) Edits Circle, Creates Subgroups, Adds Members Directly + Pending Member Auto-Join (Dave)
  5. Co-Admin (Bob) Adds, Edits & Removes Wishes for ANY Member (Composer & Group Wishlists)
  6. Carol Claims & Marks Purchased Alice's Personal & Family Wishes — Alice Hidden (Default) Wire Proof
  7. Admin Unhide -> Live Revealed Cards -> Isolation & Anti-Self-Claim -> Instant Re-Hide
  8. Demotion Atomically Clears Admin Reveal (Bob unhidden -> demoted -> blind & 403)
  9. Plain-File Disk Persistence Across Hard Rust Server Restart
  10. Responsive (1440x900 & 390x844) + Fitts (>= 44px) + WCAG AA/AAA Contrast + Zero Errors

Run directly:
  python3 tests/e2e/test_group_admins.py
"""

from __future__ import annotations

import html
import json
import math
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_google_oauth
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
from mock_resend_server import MailRustAppServer, MockResendServer
from mock_store_server import MockStoreServer

CSRF_HEADERS = {"X-Requested-With": "fetch"}

FORBIDDEN_WISHLIST_CLAIM_KEYS = (
    "claimed_by_id",
    "claimed_by_name",
    "claimed_by",
    "claimed_at",
    "purchased",
    "is_claimed",
    "buyer",
)

DAVE_USER: dict[str, str] = {
    "key": "dave",
    "sub": "google-sub-dave-004",
    "name": "Dave Lin",
    "email": "dave.lin@example.com",
    "initials": "DL",
    "bg": "#F3EEF9",
    "accent": "#5A3880",
    "ring": "#D3C2E8",
    "role_hint": "Pending admin invitee",
}


# ---------------------------------------------------------------------------
# OAuth Persona Helper (adds Dave Lin cleanly without mutating mock_google_oauth.py)
# ---------------------------------------------------------------------------

def enable_dave_oauth_persona() -> None:
    """Register Dave Lin on the in-process MockGoogleOAuthServer and chooser HTML."""
    mock_google_oauth.TEST_USERS["dave"] = dict(DAVE_USER)

    def _render_chooser_with_dave(tx_id: str, client_id: str, base_url: str) -> str:
        cards_html = []
        for key in ("alice", "bob", "carol", "dave"):
            user = mock_google_oauth.TEST_USERS[key]
            select_url = f"/oauth/authorize/select?{urlencode({'tx': tx_id, 'user': key})}"
            cards_html.append(
                f"""
                <a class="account-row" href="{html.escape(select_url)}" data-testid="oauth-user-{key}">
                  <img class="account-avatar" src="{html.escape(base_url)}/avatars/{key}.svg" alt="{html.escape(user['name'])} avatar" width="44" height="44" />
                  <div class="account-meta">
                    <div class="account-name">{html.escape(user['name'])}</div>
                    <div class="account-email">{html.escape(user['email'])}</div>
                  </div>
                  <span class="account-chevron" aria-hidden="true">→</span>
                </a>
                """
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign in – Google Accounts</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 24px; background: #F0F4F9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1F1F1F;
    }}
    .card {{
      width: 100%; max-width: 448px; background: #FFFFFF; border-radius: 20px;
      padding: 36px 32px 28px; box-shadow: 0 4px 24px rgba(0,0,0,0.08); border: 1px solid #E3E7EE;
    }}
    .g-header {{ display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 24px; }}
    h1 {{ margin: 0 0 6px; font-size: 24px; font-weight: 500; }}
    .subtitle {{ margin: 0; font-size: 15px; color: #444746; }}
    .subtitle strong {{ color: #0B57D0; }}
    .account-list {{ display: flex; flex-direction: column; border-top: 1px solid #E8EAED; }}
    .account-row {{
      display: flex; align-items: center; gap: 14px; padding: 14px 12px;
      border-bottom: 1px solid #E8EAED; text-decoration: none; color: inherit; border-radius: 10px;
    }}
    .account-row:hover {{ background: #F4F8FF; }}
    .account-avatar {{ width: 44px; height: 44px; border-radius: 9999px; flex-shrink: 0; }}
    .account-meta {{ flex: 1; min-width: 0; }}
    .account-name {{ font-size: 15px; font-weight: 600; color: #1F1F1F; }}
    .account-email {{ font-size: 13px; color: #5F6368; }}
    .account-chevron {{ color: #5F6368; font-size: 16px; }}
    .oauth-footer {{ margin-top: 20px; font-size: 12px; color: #5F6368; text-align: center; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="g-header">
      <h1>Choose an account</h1>
      <p class="subtitle">to continue to <strong>A Present For All</strong></p>
    </div>
    <div class="account-list" role="list">{"".join(cards_html)}</div>
    <div class="oauth-footer">OAuth 2.0 Authorization Code + PKCE S256 · Client <code>{html.escape(client_id)}</code></div>
  </main>
</body>
</html>"""

    mock_google_oauth.render_chooser_html = _render_chooser_with_dave


# ---------------------------------------------------------------------------
# Color, Contrast, Fitts & JSON Inspection Helpers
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

    return 0.2126 * ch(rgb[0]) + 0.7152 * ch(rgb[1]) + 0.7152 * 0 + 0.0722 * ch(rgb[2])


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
        "sample_text": raw["text"],
        "fg_hex": rgb_to_hex(eff_fg),
        "bg_hex": rgb_to_hex(eff_bg),
        "contrast_ratio": ratio,
        "wcag_grade": grade,
        "wcag_pass": ratio >= aa,
        "font_size_px": round(fs, 1),
    }


def measure_height(page: Page, selector: str) -> float:
    loc = page.locator(selector).first
    box = loc.bounding_box()
    assert box is not None, f"Element {selector} has no bounding box (not visible)"
    return round(float(box["height"]), 1)


def scan_json_for_keys(obj: Any, forbidden_keys: tuple[str, ...], path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            cur = f"{path}.{k}"
            if any(fk in kl for fk in forbidden_keys):
                hits.append(cur)
            hits.extend(scan_json_for_keys(v, forbidden_keys, cur))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(scan_json_for_keys(item, forbidden_keys, f"{path}[{i}]"))
    return hits


def api_request_json(
    page: Page,
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = dict(CSRF_HEADERS)
    kwargs: dict[str, Any] = {"headers": headers}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        kwargs["data"] = json.dumps(payload)
    fn = getattr(page.request, method.lower())
    resp = fn(url, **kwargs)
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text()}
    return resp.status, body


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


def join_circle_by_code(page: Page, invite_code: str, expected_name: str, first_circle: bool = True) -> None:
    trigger = "#btn-empty-join-group" if first_circle else "#btn-join-group"
    page.click(trigger)
    page.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
    page.fill("#input-invite-code", invite_code)
    page.click("#btn-submit-join")
    page.wait_for_selector("#workspace-view", state="visible", timeout=10000)
    page.wait_for_function(
        """(expected) => document.getElementById('active-group-name')?.textContent?.trim() === expected""",
        arg=expected_name,
        timeout=10000,
    )


def create_subgroup_ui(page: Page, name: str, description: str) -> None:
    page.click("#btn-new-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="visible", timeout=10000)
    page.fill("#input-subgroup-name", name)
    page.fill("#input-subgroup-desc", description)
    page.click("#btn-save-subgroup")
    page.wait_for_selector("#modal-subgroup[open]", state="hidden", timeout=10000)
    page.locator(f'#subgroups-grid .subgroup-card:has-text("{name}")').wait_for(
        state="visible", timeout=10000
    )


def assign_member_subgroup_ui(page: Page, member_id: str, subgroup_name: str) -> None:
    sel = page.locator(
        f'#people-list select[data-action="assign-subgroup"][data-target-kind="account_user"][data-target-id="{member_id}"]'
    )
    sel.wait_for(state="visible", timeout=10000)
    sel.select_option(label=subgroup_name)
    page.wait_for_timeout(350)


def open_tab(page: Page, tab_id: str) -> None:
    page.click(f"#{tab_id}")
    page.wait_for_timeout(200)


# ---------------------------------------------------------------------------
# Main 10-Scenario E2E Suite
# ---------------------------------------------------------------------------

def run_group_admins_suite() -> dict[str, Any]:
    enable_dave_oauth_persona()

    results: dict[str, Any] = {
        "suite": "PR #7 Group Admins & Admin Hide/Unhide Own Bought Presents E2E",
        "tests": [],
        "passed": 0,
        "failed": 0,
        "metrics": {},
    }

    def record_pass(name: str, detail: str) -> None:
        results["tests"].append({"name": name, "status": "PASS", "detail": detail})
        results["passed"] += 1
        print(f"  [PASS] {name} — {detail}")

    with tempfile.TemporaryDirectory(prefix="apfa_group_admins_e2e_") as tmp:
        data_dir = Path(tmp) / "data"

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

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)

                # ==============================================================
                # SCENARIO 1: Creator Auto-Admin & Initial Surprise Shield Hidden
                # ==============================================================
                ctx_alice = create_context(browser, {"width": 1440, "height": 900})
                page_alice = ctx_alice.new_page()
                err_alice = PageErrorTracker(page_alice, "alice")

                sign_in_via_google_oauth(page_alice, base, "alice", "Alice Rivera")
                _, alice_me = api_request_json(page_alice, "GET", f"{base}/api/me")
                alice_id = alice_me.get("user", alice_me)["id"]

                group_id, invite_code = create_circle(
                    page_alice,
                    "Winter Holiday Circle",
                    "Warm family & friends winter gift exchange",
                    first_circle=True,
                )

                # Creator role badge, Edit Circle button, and Unhide Bought Presents toggle
                badge_text = page_alice.locator("#active-group-role-badge").inner_text().strip()
                assert badge_text == "Creator", f"Expected Creator badge, got '{badge_text}'"
                assert page_alice.locator("#btn-edit-group").is_visible(), "#btn-edit-group must be visible to creator"
                toggle_btn = page_alice.locator("#btn-toggle-admin-reveal")
                assert toggle_btn.is_visible(), "#btn-toggle-admin-reveal must be visible to creator"
                assert toggle_btn.inner_text().strip() == "Unhide Bought Presents", (
                    f"Unexpected initial toggle label: {toggle_btn.inner_text()}"
                )

                st_wl, alice_wl_init = api_request_json(
                    page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert st_wl == 200
                assert alice_wl_init.get("reveal_own_claims") is False, (
                    f"Expected reveal_own_claims=false initially: {alice_wl_init}"
                )
                init_leaks = scan_json_for_keys(
                    {
                        "presents": alice_wl_init.get("presents", []),
                        "subgroup_presents": alice_wl_init.get("subgroup_presents", []),
                    },
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )
                assert not init_leaks, f"Unexpected claim keys in initial my-wishlist: {init_leaks}"

                record_pass(
                    "1. Creator Auto-Admin & Initial Surprise Shield Hidden",
                    f"Creator badge='{badge_text}', #btn-edit-group visible, toggle='Unhide Bought Presents', reveal_own_claims=false, 0 leaked keys",
                )

                # ==============================================================
                # SCENARIO 2: Non-Admin Member Strict Guards (Bob before promotion)
                # ==============================================================
                ctx_bob = create_context(browser, {"width": 1440, "height": 900})
                page_bob = ctx_bob.new_page()
                err_bob = PageErrorTracker(page_bob, "bob")

                sign_in_via_google_oauth(page_bob, base, "bob", "Bob Chen")
                _, bob_me = api_request_json(page_bob, "GET", f"{base}/api/me")
                bob_id = bob_me.get("user", bob_me)["id"]

                join_circle_by_code(page_bob, invite_code, "Winter Holiday Circle", first_circle=True)

                # UI guards on My Wishlist
                assert not page_bob.locator("#active-group-role-badge").is_visible(), (
                    "Non-admin Bob must not see role badge"
                )
                assert not page_bob.locator("#btn-edit-group").is_visible(), (
                    "Non-admin Bob must see 0 #btn-edit-group"
                )
                assert page_bob.locator("#btn-toggle-admin-reveal").count() == 0, (
                    "Non-admin Bob must have 0 #btn-toggle-admin-reveal in DOM"
                )
                shield_actions_html = page_bob.locator("#surprise-shield-actions").inner_html().strip()
                assert shield_actions_html == "", (
                    f"#surprise-shield-actions must be empty for non-admin Bob, got: {shield_actions_html}"
                )

                # UI guards on Group Wishlists
                open_tab(page_bob, "tab-others-wishlists")
                assert page_bob.locator('[data-action="add-member-wish"]').count() == 0, (
                    "Non-admin Bob must see 0 '+ Add Wish' buttons on Alice's wishlist"
                )

                # UI guards on People & Families
                open_tab(page_bob, "tab-people-families")
                assert not page_bob.locator("#btn-admin-add-member").is_visible(), (
                    "Non-admin Bob must see 0 #btn-admin-add-member"
                )
                assert not page_bob.locator("#admin-shield-control-card").is_visible(), (
                    "Non-admin Bob must see 0 #admin-shield-control-card"
                )
                assert page_bob.locator('#admin-shield-control-actions button').count() == 0
                assert page_bob.locator('[data-action="toggle-member-admin"]').count() == 0, (
                    "Non-admin Bob must see 0 'Make Admin' buttons"
                )

                # Direct API 403 Forbidden checks (all 6 endpoints)
                st_patch, _ = api_request_json(
                    page_bob, "PATCH", f"{base}/api/groups/{group_id}", {"name": "Hijacked Circle"}
                )
                assert st_patch == 403, f"Expected 403 on PATCH group, got {st_patch}"

                st_add_mem, _ = api_request_json(
                    page_bob, "POST", f"{base}/api/groups/{group_id}/members",
                    {"email": "intruder@example.com", "name": "Intruder"},
                )
                assert st_add_mem == 403, f"Expected 403 on POST members, got {st_add_mem}"

                st_set_adm, _ = api_request_json(
                    page_bob, "PUT", f"{base}/api/groups/{group_id}/members/{bob_id}/admin",
                    {"is_admin": True},
                )
                assert st_set_adm == 403, f"Expected 403 on PUT admin, got {st_set_adm}"

                st_shield, _ = api_request_json(
                    page_bob, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                    {"reveal_own_claims": True},
                )
                assert st_shield == 403, f"Expected 403 on PUT admin/surprise-shield, got {st_shield}"

                st_present_alice, _ = api_request_json(
                    page_bob, "POST", f"{base}/api/groups/{group_id}/presents",
                    {
                        "name": "Unauthorized Wish",
                        "description": "Should be rejected",
                        "url": store_server.product_url("ceramic-pour-over"),
                        "target": {"kind": "account_user", "id": alice_id},
                    },
                )
                assert st_present_alice == 403, (
                    f"Expected 403 on POST present for Alice by non-admin, got {st_present_alice}"
                )

                st_reminder, _ = api_request_json(
                    page_bob, "POST", f"{base}/api/groups/{group_id}/mail/reminder",
                    {"scope": "zero_wishes"},
                )
                assert st_reminder == 403, f"Expected 403 on POST mail/reminder, got {st_reminder}"

                record_pass(
                    "2. Non-Admin Member Strict Guards (Bob before promotion)",
                    "0 admin controls in DOM across all tabs; all 6 direct API mutations returned HTTP 403 Forbidden",
                )

                # ==============================================================
                # SCENARIO 3: Creator Promotes Bob + Creator Demotion Rejected (400)
                # ==============================================================
                open_tab(page_alice, "tab-people-families")
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-people-families")

                alice_row = page_alice.locator('#people-list .person-row:has-text("Alice Rivera")')
                alice_row.locator('.role-badge--creator:has-text("Creator")').wait_for(
                    state="visible", timeout=10000
                )
                bob_row = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
                promote_btn = bob_row.locator(
                    f'button[data-action="toggle-member-admin"][data-user-id="{bob_id}"]:has-text("Make Admin")'
                )
                promote_btn.wait_for(state="visible", timeout=10000)
                promote_btn.click()

                # Bob now shows Admin pill and Remove Admin button
                bob_row.locator('.role-badge--admin:has-text("Admin")').wait_for(
                    state="visible", timeout=10000
                )
                bob_row.locator('button:has-text("Remove Admin")').wait_for(
                    state="visible", timeout=10000
                )

                # Bob cannot demote creator Alice -> HTTP 400
                st_demote_creator, demote_creator_body = api_request_json(
                    page_bob, "PUT", f"{base}/api/groups/{group_id}/members/{alice_id}/admin",
                    {"is_admin": False},
                )
                assert st_demote_creator == 400, (
                    f"Expected 400 rejecting creator demotion, got {st_demote_creator}: {demote_creator_body}"
                )

                # Newly promoted Bob STILL starts with reveal_own_claims=false & cannot delete circle (403)
                page_bob.reload(wait_until="networkidle")
                assert page_bob.locator("#active-group-role-badge").inner_text().strip() == "Admin"
                assert page_bob.locator("#btn-edit-group").is_visible()

                _, bob_wl_after_promote = api_request_json(
                    page_bob, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert bob_wl_after_promote.get("reveal_own_claims") is False, (
                    "Newly promoted Bob must still default to reveal_own_claims=false"
                )

                open_tab(page_bob, "tab-people-families")
                page_bob.locator("#danger-zone-non-creator-note").wait_for(state="visible", timeout=10000)
                assert page_bob.locator("#btn-open-delete-group").count() == 0

                st_del_bob, _ = api_request_json(
                    page_bob, "DELETE", f"{base}/api/groups/{group_id}",
                    {"confirm_name": "Winter Holiday Circle"},
                )
                assert st_del_bob == 403, f"Co-admin Bob must get 403 on DELETE group, got {st_del_bob}"

                record_pass(
                    "3. Creator Promotes Bob to Group Admin + Creator Demotion Rejected",
                    "Bob promoted -> Admin pill; demoting creator Alice -> 400; Bob starts reveal_own_claims=false; non-creator DELETE -> 403",
                )

                # ==============================================================
                # SCENARIO 4: Co-Admin (Bob) Edits Circle, Creates Subgroups & Adds Members + Pending Auto-Join
                # ==============================================================
                page_bob.click("#btn-edit-group")
                page_bob.wait_for_selector("#modal-edit-group[open]", state="visible", timeout=10000)
                page_bob.fill("#input-edit-group-name", "Winter Holiday Circle 2026")
                page_bob.fill(
                    "#input-edit-group-desc",
                    "Updated by co-admin Bob — warm family gift exchange",
                )
                page_bob.click("#btn-submit-edit-group")
                page_bob.wait_for_selector("#modal-edit-group[open]", state="hidden", timeout=10000)
                page_bob.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle 2026'""",
                    timeout=10000,
                )

                # Verify updated circle name & description visible to Alice
                page_alice.reload(wait_until="networkidle")
                assert (
                    page_alice.locator("#active-group-name").inner_text().strip()
                    == "Winter Holiday Circle 2026"
                )
                assert "Updated by co-admin Bob" in page_alice.locator("#active-group-desc").inner_text()

                # Bob creates subgroups and assigns Alice -> Rivera, Bob -> Chen
                open_tab(page_bob, "tab-people-families")
                create_subgroup_ui(page_bob, "The Rivera Family", "Alice's household")
                create_subgroup_ui(page_bob, "The Chen Family", "Bob & Dave's household")

                assign_member_subgroup_ui(page_bob, alice_id, "The Rivera Family")
                assign_member_subgroup_ui(page_bob, bob_id, "The Chen Family")

                # Carol signs in once so Carol exists as a registered user in users/
                ctx_carol = create_context(browser, {"width": 1440, "height": 900})
                page_carol = ctx_carol.new_page()
                err_carol = PageErrorTracker(page_carol, "carol")
                sign_in_via_google_oauth(page_carol, base, "carol", "Carol Patel")
                _, carol_me = api_request_json(page_carol, "GET", f"{base}/api/me")
                carol_id = carol_me.get("user", carol_me)["id"]

                # Bob adds existing user Carol directly via #btn-admin-add-member
                page_bob.click("#btn-admin-add-member")
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                page_bob.fill("#input-admin-member-email", "carol.patel@example.com")
                with page_bob.expect_response(
                    lambda r: r.url.endswith(f"/api/groups/{group_id}/members")
                    and r.request.method == "POST"
                ) as resp_carol_add:
                    page_bob.click("#btn-submit-admin-add-member")
                carol_add_json = resp_carol_add.value.json()
                assert carol_add_json.get("outcome") == "member_added", (
                    f"Expected outcome='member_added' for Carol, got: {carol_add_json}"
                )
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)
                page_bob.locator('#people-list .person-row:has-text("Carol Patel")').wait_for(
                    state="visible", timeout=10000
                )

                # Bob pre-adds brand-new Dave Lin as pending admin in The Chen Family
                page_bob.click("#btn-admin-add-member")
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                page_bob.fill("#input-admin-member-email", "dave.lin@example.com")
                page_bob.fill("#input-admin-member-name", "Dave Lin")
                page_bob.select_option("#select-admin-member-subgroup", label="The Chen Family")
                page_bob.check("#input-admin-member-is-admin")
                with page_bob.expect_response(
                    lambda r: r.url.endswith(f"/api/groups/{group_id}/members")
                    and r.request.method == "POST"
                ) as resp_dave_add:
                    page_bob.click("#btn-submit-admin-add-member")
                dave_add_json = resp_dave_add.value.json()
                assert dave_add_json.get("outcome") == "pending_created", (
                    f"Expected outcome='pending_created' for Dave, got: {dave_add_json}"
                )
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)

                page_bob.locator("#pending-members-section:not([hidden])").wait_for(
                    state="visible", timeout=10000
                )
                dave_pending_row = page_bob.locator('#pending-members-list .person-row:has-text("Dave Lin")')
                dave_pending_row.wait_for(state="visible", timeout=10000)
                dave_pending_text = dave_pending_row.inner_text()
                assert "Waiting for sign-in" in dave_pending_text
                assert "The Chen Family" in dave_pending_text
                assert "Will join as Admin" in dave_pending_text

                # Add & remove a second pending member (temp@example.com)
                page_bob.click("#btn-admin-add-member")
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                page_bob.fill("#input-admin-member-email", "temp@example.com")
                page_bob.fill("#input-admin-member-name", "Temp Guest")
                page_bob.click("#btn-submit-admin-add-member")
                page_bob.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)
                temp_row = page_bob.locator('#pending-members-list .person-row:has-text("Temp Guest")')
                temp_row.wait_for(state="visible", timeout=10000)
                temp_row.locator('button[data-action="remove-pending-member"]').click()
                temp_row.wait_for(state="detached", timeout=10000)

                # Now Dave signs in via Google OAuth2 -> auto-joins Winter Holiday Circle 2026!
                ctx_dave = create_context(browser, {"width": 1440, "height": 900})
                page_dave = ctx_dave.new_page()
                err_dave = PageErrorTracker(page_dave, "dave")
                sign_in_via_google_oauth(page_dave, base, "dave", "Dave Lin")

                page_dave.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                assert (
                    page_dave.locator("#active-group-name").inner_text().strip()
                    == "Winter Holiday Circle 2026"
                )
                assert page_dave.locator("#active-group-role-badge").inner_text().strip() == "Admin"

                _, dave_group_res = api_request_json(page_dave, "GET", f"{base}/api/groups/{group_id}")
                dave_group = dave_group_res["group"]
                assert dave_group["is_admin"] is True
                assert dave_group["reveal_own_claims"] is False
                _, dave_wl = api_request_json(
                    page_dave, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert dave_wl["reveal_own_claims"] is False
                assert dave_wl["my_subgroup"] is not None
                assert dave_wl["my_subgroup"]["name"] == "The Chen Family"

                record_pass(
                    "4. Co-Admin Edits Circle, Subgroups, Direct Add & Pending Auto-Join (Dave)",
                    "Renamed to 'Winter Holiday Circle 2026', added Carol directly (member_added), removed temp@example.com, Dave auto-joined The Chen Family as Admin with reveal_own_claims=false",
                )

                # ==============================================================
                # SCENARIO 5: Co-Admin (Bob) Adds, Edits & Removes Wishes for ANY Member
                # ==============================================================
                open_tab(page_bob, "tab-my-wishlist")
                page_bob.reload(wait_until="networkidle")
                open_tab(page_bob, "tab-my-wishlist")

                # Verify #select-present-target has <optgroup label="Circle members (Admin)"> with Alice & Carol
                optgroup_members = page_bob.evaluate(
                    """() => {
                        const og = document.querySelector('#select-present-target optgroup[label="Circle members (Admin)"]');
                        if (!og) return null;
                        return Array.from(og.querySelectorAll('option')).map(o => ({ value: o.value, text: o.textContent.trim() }));
                    }"""
                )
                assert optgroup_members is not None, "Missing <optgroup label='Circle members (Admin)'> for admin Bob"
                member_labels = [m["text"] for m in optgroup_members]
                assert "Alice Rivera" in member_labels and "Carol Patel" in member_labels, (
                    f"Expected Alice Rivera and Carol Patel in admin optgroup, got: {member_labels}"
                )

                # Bob adds "Ceramic Pour-Over Kettle" (€68.00) directly for Alice Rivera via composer
                page_bob.select_option("#select-present-target", value=f"user:{alice_id}")
                page_bob.fill("#input-present-url", store_server.product_url("ceramic-pour-over"))
                page_bob.click("#btn-fetch-url")
                page_bob.wait_for_function(
                    """() => document.getElementById('input-present-price')?.value?.trim() === '68.00'""",
                    timeout=10000,
                )
                page_bob.fill("#input-present-name", "Ceramic Pour-Over Kettle")
                page_bob.click("#btn-add-present")
                page_bob.wait_for_timeout(500)

                # Switch to Group Wishlists: verify Kettle under Alice, add Merino Wool Throw & Fireside Board Game
                open_tab(page_bob, "tab-others-wishlists")
                alice_section = page_bob.locator('#others-wishlists-container .recipient-section:has-text("Alice Rivera")')
                alice_section.wait_for(state="visible", timeout=10000)
                kettle_card_bob = alice_section.locator('.present-card:has-text("Ceramic Pour-Over Kettle")')
                kettle_card_bob.wait_for(state="visible", timeout=10000)

                # Click + Add Wish on Alice's section header -> Merino Wool Throw (€95.00)
                alice_section.locator('button[data-action="add-member-wish"]').click()
                page_bob.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
                page_bob.fill("#input-target-present-url", store_server.product_url("merino-throw-blanket"))
                page_bob.click("#btn-target-fetch-url")
                page_bob.wait_for_function(
                    """() => document.getElementById('input-target-present-price')?.value?.trim() === '95.00'""",
                    timeout=10000,
                )
                page_bob.fill("#input-target-present-name", "Merino Wool Throw")
                page_bob.click("#btn-submit-target-present")
                page_bob.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)

                throw_card_bob = alice_section.locator('.present-card:has-text("Merino Wool Throw")')
                throw_card_bob.wait_for(state="visible", timeout=10000)
                throw_id = throw_card_bob.get_attribute("data-present-id")
                assert throw_id

                # Add shared wish "Fireside Board Game" (€55.00) for "The Rivera Family"
                rivera_section = page_bob.locator(
                    '#others-wishlists-container .recipient-section[aria-label="Shared wishes for The Rivera Family"]'
                )
                rivera_section.wait_for(state="visible", timeout=10000)
                rivera_section.locator('button[data-action="add-for-target"]').click()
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
                rivera_section.locator('.present-card:has-text("Fireside Board Game")').wait_for(
                    state="visible", timeout=10000
                )

                # Bob edits Alice's "Merino Wool Throw" price to €89.00 on Group Wishlists
                throw_card_bob.locator('button[data-action="edit-present"]').click()
                page_bob.wait_for_selector("#modal-edit-present[open]", state="visible", timeout=10000)
                page_bob.fill("#input-edit-price", "89.00")
                page_bob.click("#btn-save-present")
                page_bob.wait_for_selector("#modal-edit-present[open]", state="hidden", timeout=10000)
                page_bob.wait_for_function(
                    """(pid) => {
                        const card = document.querySelector(`#others-wishlists-container .present-card[data-present-id="${pid}"]`);
                        return card && card.textContent.includes('89');
                    }""",
                    arg=throw_id,
                    timeout=10000,
                )

                # Bob adds & removes a temporary wish for Carol
                carol_section = page_bob.locator('#others-wishlists-container .recipient-section:has-text("Carol Patel")')
                carol_section.wait_for(state="visible", timeout=10000)
                carol_section.locator('button[data-action="add-member-wish"]').click()
                page_bob.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
                page_bob.fill("#input-target-present-url", store_server.product_url("botanical-print-book"))
                page_bob.click("#btn-target-fetch-url")
                page_bob.wait_for_function(
                    """() => (document.getElementById('input-target-present-name')?.value || '').trim().length > 0""",
                    timeout=10000,
                )
                page_bob.fill("#input-target-present-name", "Temp Carol Wish")
                page_bob.click("#btn-submit-target-present")
                page_bob.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)
                temp_carol_card = carol_section.locator('.present-card:has-text("Temp Carol Wish")')
                temp_carol_card.wait_for(state="visible", timeout=10000)
                temp_carol_card.locator('button[data-action="delete-present"]').click()
                page_bob.wait_for_selector("#modal-confirm-delete[open]", state="visible", timeout=10000)
                page_bob.click("#btn-confirm-delete")
                page_bob.wait_for_selector("#modal-confirm-delete[open]", state="hidden", timeout=10000)
                temp_carol_card.wait_for(state="detached", timeout=10000)

                record_pass(
                    "5. Co-Admin (Bob) Adds, Edits & Removes Wishes for ANY Member",
                    "Added Ceramic Pour-Over Kettle (€68) via composer, Merino Wool Throw (edited €95->€89) & Fireside Board Game (€55) for Rivera Family, added & removed Temp Carol Wish",
                )

                # ==============================================================
                # SCENARIO 6: Carol Claims & Marks Purchased — Alice Hidden Wire Proof
                # ==============================================================
                page_carol.reload(wait_until="networkidle")
                page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                open_tab(page_carol, "tab-others-wishlists")

                # Claim Kettle & Board Game
                carol_kettle = page_carol.locator('#others-wishlists-container .present-card:has-text("Ceramic Pour-Over Kettle")')
                carol_kettle.wait_for(state="visible", timeout=10000)
                carol_kettle.locator('button[data-action="claim"]').click()
                carol_kettle.locator('button[data-action="unclaim"]').wait_for(state="visible", timeout=10000)

                carol_game = page_carol.locator('#others-wishlists-container .present-card:has-text("Fireside Board Game")')
                carol_game.wait_for(state="visible", timeout=10000)
                carol_game.locator('button[data-action="claim"]').click()
                carol_game.locator('button[data-action="unclaim"]').wait_for(state="visible", timeout=10000)

                # Mark Kettle as Purchased in Presents I'm Buying
                open_tab(page_carol, "tab-my-buying")
                buying_kettle = page_carol.locator('#my-buying-list .buying-item:has-text("Ceramic Pour-Over Kettle")')
                buying_kettle.wait_for(state="visible", timeout=10000)
                buying_kettle.locator('button[data-action="toggle-purchase"]').click()
                buying_kettle.locator('button[data-action="toggle-purchase"][aria-pressed="true"]').wait_for(
                    state="visible", timeout=10000
                )

                # Alice reloads My Wishlist -> Hidden by default!
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-my-wishlist")
                page_alice.locator('#my-wishlist-grid .present-card:has-text("Ceramic Pour-Over Kettle")').wait_for(
                    state="visible", timeout=10000
                )
                page_alice.locator('#my-subgroup-wishlist-grid .present-card:has-text("Fireside Board Game")').wait_for(
                    state="visible", timeout=10000
                )

                st_h, alice_wl_hidden = api_request_json(
                    page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert st_h == 200
                assert alice_wl_hidden["reveal_own_claims"] is False
                assert len(alice_wl_hidden["presents"]) == 2
                assert len(alice_wl_hidden["subgroup_presents"]) == 1
                hidden_leaks = scan_json_for_keys(
                    {
                        "presents": alice_wl_hidden["presents"],
                        "subgroup_presents": alice_wl_hidden["subgroup_presents"],
                    },
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )
                assert not hidden_leaks, f"Wire leak while hidden! Found keys: {hidden_leaks}"

                # DOM shows ZERO buyer names or status badges
                my_wl_text = (
                    page_alice.locator("#my-wishlist-grid").inner_text()
                    + "\n"
                    + page_alice.locator("#my-subgroup-wishlist-grid").inner_text()
                )
                assert "Carol" not in my_wl_text, f"Buyer name leaked into hidden DOM: {my_wl_text}"
                assert page_alice.locator("#my-wishlist-grid .status-badge").count() == 0
                assert page_alice.locator("#my-subgroup-wishlist-grid .status-badge").count() == 0

                record_pass(
                    "6. Carol Claims & Purchases Alice's Wishes — Hidden Wire & DOM Proof",
                    "Carol purchased Kettle & claimed Board Game; Alice GET /my-wishlist has reveal_own_claims=false and 0 claim/buyer/purchased keys; 0 buyer badges in DOM",
                )

                # ==============================================================
                # SCENARIO 7: Admin Unhide -> Revealed Cards -> Isolation & Anti-Self-Claim -> Re-Hide
                # ==============================================================
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
                page_alice.click("#btn-confirm-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)

                # Verify amber revealed banner + summary + subgroup pill + card badges
                page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)
                assert (
                    page_alice.locator("#surprise-shield-title").inner_text().strip()
                    == "Bought Presents Visible (Admin View)"
                )
                summary_txt = page_alice.locator("#surprise-shield-summary").inner_text().strip()
                assert summary_txt == "2 claimed · 1 purchased · 1 available", (
                    f"Unexpected summary pill text: '{summary_txt}'"
                )
                assert (
                    "Bought Presents Visible (Admin)"
                    in page_alice.locator("#my-subgroup-shield-pill").inner_text()
                )

                kettle_card_alice = page_alice.locator(
                    '#my-wishlist-grid .present-card:has-text("Ceramic Pour-Over Kettle")'
                )
                assert "Purchased by Carol Patel" in kettle_card_alice.locator(".status-badge--purchased").inner_text()

                throw_card_alice = page_alice.locator(
                    '#my-wishlist-grid .present-card:has-text("Merino Wool Throw")'
                )
                assert "Available — not claimed yet" in throw_card_alice.locator(".status-badge--neutral").inner_text()

                game_card_alice = page_alice.locator(
                    '#my-subgroup-wishlist-grid .present-card:has-text("Fireside Board Game")'
                )
                assert "Claimed by Carol Patel" in game_card_alice.locator(".status-badge--other").inner_text()

                # Wire JSON check while unhidden
                st_rev, alice_wl_rev = api_request_json(
                    page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert st_rev == 200
                assert alice_wl_rev["reveal_own_claims"] is True
                by_name = {
                    x["name"]: x
                    for x in alice_wl_rev["presents"] + alice_wl_rev["subgroup_presents"]
                }
                assert by_name["Ceramic Pour-Over Kettle"]["claimed_by_name"] == "Carol Patel"
                assert by_name["Ceramic Pour-Over Kettle"]["purchased"] is True
                assert by_name["Fireside Board Game"]["claimed_by_name"] == "Carol Patel"
                assert by_name["Fireside Board Game"]["purchased"] is False
                assert "claimed_by_id" not in by_name["Merino Wool Throw"]
                assert "claimed_by_name" not in by_name["Merino Wool Throw"]
                assert by_name["Merino Wool Throw"].get("purchased") is False

                # Isolation checks: Bob (co-admin), Dave (co-admin), Carol (non-admin)
                _, bob_wl_iso = api_request_json(page_bob, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
                assert bob_wl_iso["reveal_own_claims"] is False
                assert not scan_json_for_keys(
                    {"presents": bob_wl_iso["presents"], "subgroup_presents": bob_wl_iso["subgroup_presents"]},
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )

                _, dave_wl_iso = api_request_json(page_dave, "GET", f"{base}/api/groups/{group_id}/my-wishlist")
                assert dave_wl_iso["reveal_own_claims"] is False
                assert not scan_json_for_keys(
                    {"presents": dave_wl_iso["presents"], "subgroup_presents": dave_wl_iso["subgroup_presents"]},
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )

                st_carol_shield, _ = api_request_json(
                    page_carol, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                    {"reveal_own_claims": True},
                )
                assert st_carol_shield == 403, f"Non-admin Carol must get 403, got {st_carol_shield}"

                # Anti-self-claim while unhidden
                st_self_claim, _ = api_request_json(
                    page_alice, "POST", f"{base}/api/groups/{group_id}/presents/{throw_id}/claim", {}
                )
                assert st_self_claim == 403, f"Admin self-claim while unhidden must return 403, got {st_self_claim}"

                # Instant Re-Hide (no modal needed)
                assert page_alice.locator("#btn-toggle-admin-reveal").inner_text().strip() == "Hide Bought Presents"
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_function(
                    """() => !document.getElementById('surprise-shield-banner')?.classList.contains('shield-banner--revealed')""",
                    timeout=10000,
                )
                assert page_alice.locator("#surprise-shield-title").inner_text().strip() == "Surprise Shield Active"
                assert page_alice.locator("#my-wishlist-grid .status-badge").count() == 0
                assert page_alice.locator("#my-subgroup-wishlist-grid .status-badge").count() == 0

                _, alice_wl_rehidden = api_request_json(
                    page_alice, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert alice_wl_rehidden["reveal_own_claims"] is False
                assert not scan_json_for_keys(
                    {
                        "presents": alice_wl_rehidden["presents"],
                        "subgroup_presents": alice_wl_rehidden["subgroup_presents"],
                    },
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )

                record_pass(
                    "7. Admin Unhide -> Live Revealed Cards -> Isolation & Anti-Self-Claim -> Re-Hide",
                    "Amber banner + '2 claimed · 1 purchased · 1 available', Purchased/Claimed/Available pills verified; Bob/Dave still hidden, Carol 403, self-claim 403; 1-click re-hide restores 0 wire keys",
                )

                # ==============================================================
                # SCENARIO 8: Demotion Atomically Clears Admin Reveal
                # ==============================================================
                open_tab(page_bob, "tab-my-wishlist")
                page_bob.click("#btn-toggle-admin-reveal")
                page_bob.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
                page_bob.click("#btn-confirm-admin-reveal")
                page_bob.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)
                page_bob.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)
                _, bob_wl_unhidden = api_request_json(
                    page_bob, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert bob_wl_unhidden["reveal_own_claims"] is True

                # Alice demotes Bob via Remove Admin on People & Families
                open_tab(page_alice, "tab-people-families")
                bob_row_alice = page_alice.locator('#people-list .person-row:has-text("Bob Chen")')
                bob_row_alice.locator('button[data-action="toggle-member-admin"]:has-text("Remove Admin")').click()
                bob_row_alice.locator('button[data-action="toggle-member-admin"]:has-text("Make Admin")').wait_for(
                    state="visible", timeout=10000
                )

                # Bob reloads -> demoted & reveal atomically cleared!
                page_bob.reload(wait_until="networkidle")
                open_tab(page_bob, "tab-my-wishlist")
                assert page_bob.locator("#btn-toggle-admin-reveal").count() == 0
                assert not page_bob.locator("#surprise-shield-banner").evaluate(
                    "el => el.classList.contains('shield-banner--revealed')"
                )
                _, bob_grp_demoted = api_request_json(page_bob, "GET", f"{base}/api/groups/{group_id}")
                assert bob_grp_demoted["group"]["is_admin"] is False
                assert bob_grp_demoted["group"]["reveal_own_claims"] is False

                _, bob_wl_demoted = api_request_json(
                    page_bob, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert bob_wl_demoted["reveal_own_claims"] is False
                assert not scan_json_for_keys(
                    {
                        "presents": bob_wl_demoted["presents"],
                        "subgroup_presents": bob_wl_demoted["subgroup_presents"],
                    },
                    FORBIDDEN_WISHLIST_CLAIM_KEYS,
                )

                st_bob_post_demote, _ = api_request_json(
                    page_bob, "PUT", f"{base}/api/groups/{group_id}/admin/surprise-shield",
                    {"reveal_own_claims": True},
                )
                assert st_bob_post_demote == 403

                record_pass(
                    "8. Demotion Atomically Clears Admin Reveal",
                    "Bob unhidden -> Alice clicked Remove Admin -> Bob is_admin=false, reveal_own_claims=false, 0 toggle buttons, 0 wire keys, PUT surprise-shield -> 403",
                )

                # ==============================================================
                # SCENARIO 9: Plain-File Disk Persistence Across Hard Rust Server Restart
                # ==============================================================
                # Alice unhides again & adds a pending member so all 3 new disk fields are populated
                open_tab(page_alice, "tab-my-wishlist")
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
                page_alice.click("#btn-confirm-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)
                page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)

                open_tab(page_alice, "tab-people-families")
                page_alice.click("#btn-admin-add-member")
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                page_alice.fill("#input-admin-member-email", "eve.persist@example.com")
                page_alice.fill("#input-admin-member-name", "Eve Persist")
                page_alice.check("#input-admin-member-is-admin")
                page_alice.click("#btn-submit-admin-add-member")
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)
                page_alice.locator('#pending-members-list .person-row:has-text("Eve Persist")').wait_for(
                    state="visible", timeout=10000
                )

                # Inspect actual plain JSON file on disk
                group_json_path = data_dir / "groups" / f"{group_id}.json"
                assert group_json_path.is_file(), f"Group JSON missing on disk: {group_json_path}"
                disk_raw = group_json_path.read_text(encoding="utf-8")
                assert "\n  " in disk_raw, "Expected pretty-printed JSON on disk"
                disk_group = json.loads(disk_raw)
                assert alice_id in disk_group["admin_reveal_own_claims"], (
                    f"Alice missing from admin_reveal_own_claims: {disk_group['admin_reveal_own_claims']}"
                )
                assert bob_id not in disk_group["admin_reveal_own_claims"], (
                    f"Demoted Bob must not be in admin_reveal_own_claims: {disk_group['admin_reveal_own_claims']}"
                )
                assert bob_id not in disk_group["admin_ids"]
                _, dave_me = api_request_json(page_dave, "GET", f"{base}/api/me")
                dave_id = dave_me.get("user", dave_me)["id"]
                assert dave_id in disk_group["admin_ids"], f"Dave missing from admin_ids: {disk_group['admin_ids']}"
                assert any(
                    pm["email"] == "eve.persist@example.com" and pm["make_admin"] is True
                    for pm in disk_group["pending_members"]
                ), f"Pending Eve missing from disk JSON: {disk_group['pending_members']}"

                # Hard restart Rust server process on the exact same DATA_DIR & port
                rust_server.restart()

                # Reload Alice, Dave, and Carol
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-my-wishlist")
                page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)
                assert "Purchased by Carol Patel" in page_alice.locator("#my-wishlist-grid").inner_text()
                open_tab(page_alice, "tab-people-families")
                page_alice.locator('#pending-members-list .person-row:has-text("Eve Persist")').wait_for(
                    state="visible", timeout=10000
                )

                page_dave.reload(wait_until="networkidle")
                assert page_dave.locator("#active-group-role-badge").inner_text().strip() == "Admin"
                _, dave_wl_post = api_request_json(
                    page_dave, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert dave_wl_post["reveal_own_claims"] is False

                page_carol.reload(wait_until="networkidle")
                open_tab(page_carol, "tab-my-wishlist")
                assert page_carol.locator("#btn-toggle-admin-reveal").count() == 0
                _, carol_wl_post = api_request_json(
                    page_carol, "GET", f"{base}/api/groups/{group_id}/my-wishlist"
                )
                assert carol_wl_post["reveal_own_claims"] is False

                record_pass(
                    "9. Plain-File Disk Persistence Across Hard Rust Server Restart",
                    f"Verified data/groups/{group_id}.json pretty JSON (admin_ids, pending_members, admin_reveal_own_claims) survived hard server restart for Alice, Dave & Carol",
                )

                # ==============================================================
                # SCENARIO 10: Responsive (1440x900 & 390x844) + Fitts (>= 44px) + WCAG + Zero Errors
                # ==============================================================
                contrast_checks: list[dict[str, Any]] = []
                fitts_checks: dict[str, float] = {}
                overflow_checks: list[str] = []

                # Desktop 1440x900 audits on Alice (Revealed My Wishlist)
                page_alice.set_viewport_size({"width": 1440, "height": 900})
                open_tab(page_alice, "tab-my-wishlist")
                assert_no_horizontal_overflow(page_alice, "desktop-my-wishlist-revealed")
                assert_all_visible_images_loaded(page_alice, "desktop-my-wishlist-revealed")
                overflow_checks.append("desktop-1440-my-wishlist-revealed: 0px")

                contrast_checks.append(measure_contrast(page_alice, "#active-group-role-badge", "Creator Role Badge"))
                contrast_checks.append(measure_contrast(page_alice, "#surprise-shield-title", "Revealed Shield Title"))
                contrast_checks.append(measure_contrast(page_alice, "#surprise-shield-summary", "Revealed Shield Summary"))
                contrast_checks.append(measure_contrast(page_alice, "#btn-toggle-admin-reveal", "Hide Bought Presents Btn"))
                contrast_checks.append(measure_contrast(page_alice, "#my-subgroup-shield-pill", "Subgroup Revealed Pill"))
                contrast_checks.append(measure_contrast(page_alice, "#my-wishlist-grid .status-badge--purchased", "Purchased Status Pill"))
                contrast_checks.append(measure_contrast(page_alice, "#my-subgroup-wishlist-grid .status-badge--other", "Claimed Status Pill"))
                contrast_checks.append(measure_contrast(page_alice, "#my-wishlist-grid .status-badge--neutral", "Available Status Pill"))

                fitts_checks["btn_edit_group_desktop"] = measure_height(page_alice, "#btn-edit-group")
                fitts_checks["btn_toggle_admin_reveal_desktop"] = measure_height(page_alice, "#btn-toggle-admin-reveal")

                # Group Wishlists admin controls
                open_tab(page_alice, "tab-others-wishlists")
                assert_no_horizontal_overflow(page_alice, "desktop-group-wishlists-admin")
                overflow_checks.append("desktop-1440-group-wishlists-admin: 0px")
                fitts_checks["btn_add_member_wish_desktop"] = measure_height(
                    page_alice, '#others-wishlists-container button[data-action="add-member-wish"]'
                )

                # People & Families (Admin roles + Pending + Admin Shield Card)
                open_tab(page_alice, "tab-people-families")
                assert_no_horizontal_overflow(page_alice, "desktop-people-admin")
                overflow_checks.append("desktop-1440-people-admin: 0px")
                contrast_checks.append(measure_contrast(page_alice, "#people-list .role-badge--admin", "Admin Role Badge"))
                contrast_checks.append(measure_contrast(page_alice, "#admin-shield-control-title", "Admin Shield Card Title"))
                contrast_checks.append(measure_contrast(page_alice, "#admin-shield-control-badge", "Admin Shield Card Badge"))
                fitts_checks["btn_admin_add_member_desktop"] = measure_height(page_alice, "#btn-admin-add-member")
                fitts_checks["btn_toggle_member_admin_desktop"] = measure_height(
                    page_alice, '#people-list button[data-action="toggle-member-admin"]'
                )
                fitts_checks["btn_remove_pending_desktop"] = measure_height(
                    page_alice, '#pending-members-list button[data-action="remove-pending-member"]'
                )
                fitts_checks["btn_admin_shield_card_toggle_desktop"] = measure_height(
                    page_alice, '#admin-shield-control-actions button[data-action="toggle-admin-reveal"]'
                )

                # Hidden state banner + reveal confirm modal contrast & Fitts
                open_tab(page_alice, "tab-my-wishlist")
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_function(
                    """() => !document.getElementById('surprise-shield-banner')?.classList.contains('shield-banner--revealed')""",
                    timeout=10000,
                )
                assert_no_horizontal_overflow(page_alice, "desktop-my-wishlist-hidden")
                overflow_checks.append("desktop-1440-my-wishlist-hidden: 0px")
                contrast_checks.append(measure_contrast(page_alice, "#surprise-shield-title", "Hidden Shield Title"))
                contrast_checks.append(measure_contrast(page_alice, "#btn-toggle-admin-reveal", "Unhide Bought Presents Btn"))

                # Modals desktop + mobile overflow checks
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
                contrast_checks.append(
                    measure_contrast(page_alice, "#modal-admin-reveal-confirm-desc", "Reveal Confirm Callout Text")
                )
                fitts_checks["btn_confirm_admin_reveal"] = measure_height(page_alice, "#btn-confirm-admin-reveal")
                assert_no_horizontal_overflow(page_alice, "desktop-modal-reveal-confirm")
                page_alice.click('#modal-admin-reveal-confirm [data-close-modal="modal-admin-reveal-confirm"]')
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)

                page_alice.click("#btn-edit-group")
                page_alice.wait_for_selector("#modal-edit-group[open]", state="visible", timeout=10000)
                fitts_checks["btn_submit_edit_group"] = measure_height(page_alice, "#btn-submit-edit-group")
                assert_no_horizontal_overflow(page_alice, "desktop-modal-edit-group")
                page_alice.click('#modal-edit-group [data-close-modal="modal-edit-group"]')
                page_alice.wait_for_selector("#modal-edit-group[open]", state="hidden", timeout=10000)

                open_tab(page_alice, "tab-people-families")
                page_alice.click("#btn-admin-add-member")
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                fitts_checks["btn_submit_admin_add_member"] = measure_height(page_alice, "#btn-submit-admin-add-member")
                assert_no_horizontal_overflow(page_alice, "desktop-modal-admin-add-member")
                page_alice.click('#modal-admin-add-member [data-close-modal="modal-admin-add-member"]')
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)

                # Mobile 390x844 checks across all tabs & modals
                page_alice.set_viewport_size({"width": 390, "height": 844})
                open_tab(page_alice, "tab-my-wishlist")
                assert_no_horizontal_overflow(page_alice, "mobile-390-my-wishlist-hidden")
                overflow_checks.append("mobile-390-my-wishlist-hidden: 0px")
                fitts_checks["btn_toggle_admin_reveal_mobile"] = measure_height(page_alice, "#btn-toggle-admin-reveal")

                # Open reveal confirm modal on mobile & unhide
                page_alice.click("#btn-toggle-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-modal-reveal-confirm")
                overflow_checks.append("mobile-390-modal-reveal-confirm: 0px")
                page_alice.click("#btn-confirm-admin-reveal")
                page_alice.wait_for_selector("#modal-admin-reveal-confirm[open]", state="hidden", timeout=10000)
                page_alice.wait_for_selector("#surprise-shield-banner.shield-banner--revealed", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-my-wishlist-revealed")
                overflow_checks.append("mobile-390-my-wishlist-revealed: 0px")

                open_tab(page_alice, "tab-others-wishlists")
                assert_no_horizontal_overflow(page_alice, "mobile-390-group-wishlists-admin")
                overflow_checks.append("mobile-390-group-wishlists-admin: 0px")

                open_tab(page_alice, "tab-people-families")
                assert_no_horizontal_overflow(page_alice, "mobile-390-people-admin")
                overflow_checks.append("mobile-390-people-admin: 0px")

                page_alice.click("#btn-admin-add-member")
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-modal-admin-add-member")
                overflow_checks.append("mobile-390-modal-admin-add-member: 0px")
                page_alice.click('#modal-admin-add-member [data-close-modal="modal-admin-add-member"]')
                page_alice.wait_for_selector("#modal-admin-add-member[open]", state="hidden", timeout=10000)

                page_alice.click("#btn-edit-group")
                page_alice.wait_for_selector("#modal-edit-group[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-modal-edit-group")
                overflow_checks.append("mobile-390-modal-edit-group: 0px")
                page_alice.click('#modal-edit-group [data-close-modal="modal-edit-group"]')
                page_alice.wait_for_selector("#modal-edit-group[open]", state="hidden", timeout=10000)

                # Assert WCAG AA/AAA >= 4.5:1 on every measured token
                for ck in contrast_checks:
                    assert ck["wcag_pass"], f"WCAG contrast FAILED on {ck['label']}: {ck}"

                # Assert Fitts's Law >= 44px on every interactive button
                for k, h in fitts_checks.items():
                    assert h >= 44.0, f"Fitts's Law target height < 44px for {k}: {h}px"

                # Assert ZERO browser console/page/asset errors across ALL 4 user contexts
                err_alice.assert_clean()
                err_bob.assert_clean()
                err_carol.assert_clean()
                err_dave.assert_clean()

                results["metrics"] = {
                    "wcag_contrast_checks": contrast_checks,
                    "fitts_target_heights_px": fitts_checks,
                    "responsive_overflow_checks": overflow_checks,
                    "console_errors": 0,
                    "page_errors": 0,
                    "failed_assets": 0,
                }

                min_contrast = min(c["contrast_ratio"] for c in contrast_checks)
                min_fitts = min(fitts_checks.values())
                record_pass(
                    "10. Responsive (1440x900 & 390x844) + Fitts (>= 44px) + WCAG AA/AAA + Zero Errors",
                    f"{len(overflow_checks)} layouts 0px overflow; {len(contrast_checks)} WCAG checks PASS (min {min_contrast}:1); {len(fitts_checks)} Fitts checks >= 44px (min {min_fitts}px); 0 console/page errors",
                )

                ctx_alice.close()
                ctx_bob.close()
                ctx_carol.close()
                ctx_dave.close()
                browser.close()
        except Exception as exc:
            results["failed"] += 1
            results["error"] = f"{type(exc).__name__}: {exc}"
            results["traceback"] = traceback.format_exc()
            raise
        finally:
            rust_server.stop()
            resend_server.stop()
            store_server.stop()
            oauth_server.stop()

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = PROOFS_DIR / "group_admins_e2e_report.json"
    report_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved E2E report -> {report_path}")
    return results


if __name__ == "__main__":
    print("=" * 78)
    print("Running PR #7 Group Admins & Hide/Unhide Bought Presents E2E Suite (10/10)")
    print("=" * 78)
    res = run_group_admins_suite()
    print(f"\nSUMMARY: {res['passed']} passed, {res['failed']} failed.")
    sys.exit(0 if res["failed"] == 0 else 1)
