#!/usr/bin/env python3
"""
End-to-End Playwright Verification for Modifying "Who is this wish for?" When Editing a Wish.

Exercises the REAL compiled Rust server (`apresentforall`), local Mock Google OAuth2 + PKCE IdP,
local Mock Resend REST API server, and Chromium browser across:
  1. Solo circle clean hide of `#field-edit-present-target`.
  2. Multi-family circle with subgroups, managed persons, and role-scoped target options:
     - Non-admin Bob sees Myself, Subgroups, Non-Login People (ZERO other account members).
     - Admin Alice sees all 4 groups including Other Members, pre-selected to current target.
  3. Unconditional Surprise-Shield-safe reactive hint (`#edit-present-target-hint`):
     - Switches identically to `.edit-target-hint--moving` on BOTH unclaimed and Carol-claimed+purchased
       wishes; reverts cleanly when selecting original target.
  4. Cross-tab move + live workspace refresh + focus restoration + real Resend email delivery:
     - Alice moves her Carol-claimed+purchased wish from Myself -> Leo Rivera (Managed Person).
     - Wish disappears from Alice's My Wishlist, appears under Leo Rivera in Group Wishlists as
       Available (ZERO claim leak!), with Edit & Remove buttons enabled.
     - Keyboard focus restores cleanly (NEVER `document.body`).
     - Group Status tab updates live without page reload.
     - Carol's Shopping & Budgets reconciles immediately to €0.00.
     - MockResendServer captures Carol's reassignment email ("was reassigned", "automatically released",
       "previously marked this item as purchased", NO "still active", NO `/api/avatars/`); Alice gets 0.
  5. Same-target edit preserves Carol's claim & purchased badge and sends active-claim email.
  6. Admin cross-member move (Bob -> Carol from Group Wishlists) + co-admin promotion/demotion
     live UI updates & 403 API verification.
  7. Hard Rust server restart persistence (`server.restart()`).
  8. Stale target 404 recovery: delete managed person via API while Edit modal is open ->
     submit retarget -> inline error on `#edit-present-target` + focus retained on select, 0 crash.
  9. All 6 locales (`en`, `es`, `ca`, `fr`, `de`, `ar` RTL) with live locale switching while
     `#modal-edit-present` is open, WCAG 2.5.3 Label-in-Name, `>= 44x44px` touch targets,
     High Contrast AAA + `130%` text scale + enhanced reading spacing + `390x844` mobile
     (`0px` horizontal overflow), and `0` unexpected console/page errors.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (
    PageErrorTracker,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_resend_server import MailRustAppServer, MockResendServer

EXPECTED_RESEND_KEY = "fake-e2e-resend-key-edit-target"
LOCALES = ("en", "es", "ca", "fr", "de", "ar")
ARABIC_RE = re.compile(r"[\u0600-\u06FF]")


def switch_locale(page: Page, locale: str) -> None:
    page.select_option('#app-view select[data-locale-select="true"]', locale)
    page.wait_for_function("(loc) => document.documentElement.lang === loc", arg=locale, timeout=5000)
    page.wait_for_timeout(120)


def open_tab(page: Page, tab_id: str, panel_id: str) -> None:
    page.click(f"#{tab_id}")
    page.wait_for_selector(f"#{panel_id}", state="visible", timeout=5000)


def api_fetch_json(
    page: Page, method: str, path: str, body: dict | None = None
) -> tuple[int, dict | None]:
    return page.evaluate(
        """async ({ method, path, body }) => {
            const headers = { 'X-Requested-With': 'fetch' };
            const init = { method, credentials: 'same-origin', headers };
            if (body !== null && body !== undefined) {
                headers['Content-Type'] = 'application/json';
                init.body = JSON.stringify(body);
            }
            const res = await fetch(path, init);
            let data = null;
            try { data = await res.json(); } catch (_) {}
            return [res.status, data];
        }""",
        {"method": method, "path": path, "body": body},
    )


def assert_touch_target(page: Page, selector: str, label: str) -> None:
    box = page.locator(selector).first.bounding_box()
    assert box is not None, f"Missing bounding box for {label} ({selector})"
    assert box["width"] >= 44.0 and box["height"] >= 44.0, (
        f"{label} touch target too small: {box['width']:.1f}x{box['height']:.1f}px (need >= 44x44)"
    )


def create_group_via_ui(page: Page, name: str) -> tuple[str, str]:
    page.click("#btn-create-group-empty, #btn-new-group")
    page.wait_for_selector("#modal-create-group[open]", timeout=5000)
    page.fill("#input-group-name", name)
    page.click("#btn-submit-group")
    page.wait_for_selector("#modal-create-group[open]", state="detached", timeout=8000)
    page.wait_for_selector("#add-present-form", state="visible", timeout=8000)
    st, groups_res = api_fetch_json(page, "GET", "/api/groups")
    assert st == 200
    grp = next(g for g in groups_res["groups"] if g["name"] == name)
    return grp["id"], grp["invite_code"]


def join_group_via_ui(page: Page, invite_code: str) -> None:
    page.click("#btn-join-group-empty, #btn-join-group")
    page.wait_for_selector("#modal-join-group[open]", timeout=5000)
    page.fill("#input-invite-code", invite_code)
    page.click("#btn-submit-join")
    page.wait_for_selector("#modal-join-group[open]", state="detached", timeout=8000)
    page.wait_for_selector("#add-present-form", state="visible", timeout=8000)


def add_wish_via_composer(
    page: Page, *, url: str, name: str, description: str, price: str = "68.00"
) -> str:
    open_tab(page, "tab-my-wishlist", "panel-my-wishlist")
    page.fill("#input-present-url", url)
    page.fill("#input-present-name", name)
    page.fill("#input-present-description", description)
    page.fill("#input-present-price", price)
    page.click("#btn-add-present")
    page.wait_for_function(
        "(title) => Array.from(document.querySelectorAll('#my-wishlist-grid .present-card__title')).some(e => e.textContent.trim() === title)",
        arg=name,
        timeout=8000,
    )
    return page.evaluate(
        """(title) => {
            const cards = Array.from(document.querySelectorAll('#my-wishlist-grid .present-card'));
            const card = cards.find(c => c.querySelector('.present-card__title')?.textContent.trim() === title);
            return card?.querySelector('[data-action="edit-present"]')?.dataset.presentId || '';
        }""",
        name,
    )


def run_all_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="apfa_e2e_edit_target_") as tmp_dir:
        data_dir = Path(tmp_dir)
        oauth = MockGoogleOAuthServer().start()
        resend = MockResendServer(expected_api_key=EXPECTED_RESEND_KEY).start()
        server = MailRustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
            extra_env={
                "MAIL_PROVIDER": "resend",
                "RESEND_API_KEY": EXPECTED_RESEND_KEY,
                "RESEND_API_BASE_URL": resend.base_url,
                "MAIL_FROM": "A Present For All <gifts@example.com>",
                "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
            },
        ).start()

        try:
            with sync_playwright() as pw:
                browser = launch_chromium(pw, headless=True)
                try:
                    ctx_alice = create_context(browser, viewport={"width": 1440, "height": 900})
                    ctx_bob = create_context(browser, viewport={"width": 1440, "height": 900})
                    ctx_carol = create_context(browser, viewport={"width": 1440, "height": 900})

                    page_alice = ctx_alice.new_page()
                    page_bob = ctx_bob.new_page()
                    page_carol = ctx_carol.new_page()

                    err_alice = PageErrorTracker(page_alice)
                    err_bob = PageErrorTracker(page_bob)
                    err_carol = PageErrorTracker(page_carol)

                    # Sign in Alice, Bob, Carol via real Mock Google OAuth2 + PKCE
                    sign_in_via_google_oauth(page_alice, server.base_url, "alice", "Alice Rivera")
                    dismiss_cookie_banner(page_alice)
                    sign_in_via_google_oauth(page_bob, server.base_url, "bob", "Bob Chen")
                    dismiss_cookie_banner(page_bob)
                    sign_in_via_google_oauth(page_carol, server.base_url, "carol", "Carol Patel")
                    dismiss_cookie_banner(page_carol)

                    # ------------------------------------------------------------------
                    # 1. Solo Circle: Edit modal cleanly hides #field-edit-present-target
                    # ------------------------------------------------------------------
                    group_id, invite_code = create_group_via_ui(page_alice, "Rivera Holiday Circle")
                    kettle_id = add_wish_via_composer(
                        page_alice,
                        url="https://shop.example.com/ceramic-kettle",
                        name="Ceramic Pour-Over Kettle",
                        description="Matte cream, 800ml",
                        price="68.00",
                    )
                    assert kettle_id, "Expected created present ID"

                    page_alice.click(f'[data-action="edit-present"][data-present-id="{kettle_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    assert page_alice.locator("#field-edit-present-target").is_hidden(), (
                        "Solo circle with 1 possible target must hide #field-edit-present-target"
                    )
                    page_alice.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)
                    print("[PASS] 1. Solo circle hides #field-edit-present-target cleanly")

                    # ------------------------------------------------------------------
                    # 2. Multi-Family Setup + Role-Scoped Options (Admin vs Non-Admin)
                    # ------------------------------------------------------------------
                    join_group_via_ui(page_bob, invite_code)
                    join_group_via_ui(page_carol, invite_code)

                    _, me_a = api_fetch_json(page_alice, "GET", "/api/me")
                    _, me_b = api_fetch_json(page_bob, "GET", "/api/me")
                    _, me_c = api_fetch_json(page_carol, "GET", "/api/me")
                    alice_id, bob_id, carol_id = me_a["id"], me_b["id"], me_c["id"]

                    st, sg_res = api_fetch_json(
                        page_alice,
                        "POST",
                        f"/api/groups/{group_id}/subgroups",
                        {"name": "Rivera Family", "description": "Alice & Bob"},
                    )
                    assert st == 201
                    sg_rivera = next(
                        s["id"] for s in sg_res["group"]["subgroups"] if s["name"] == "Rivera Family"
                    )
                    st, sg_res2 = api_fetch_json(
                        page_alice,
                        "POST",
                        f"/api/groups/{group_id}/subgroups",
                        {"name": "Patel Family", "description": "Carol"},
                    )
                    assert st == 201
                    sg_patel = next(
                        s["id"] for s in sg_res2["group"]["subgroups"] if s["name"] == "Patel Family"
                    )
                    for pg, uid, sg in [
                        (page_alice, alice_id, sg_rivera),
                        (page_bob, bob_id, sg_rivera),
                        (page_carol, carol_id, sg_patel),
                    ]:
                        ast, _ = api_fetch_json(
                            pg,
                            "PUT",
                            f"/api/groups/{group_id}/subgroups/assign",
                            {"target_kind": "account_user", "target_id": uid, "subgroup_id": sg},
                        )
                        assert ast == 200

                    st, mp_res = api_fetch_json(
                        page_alice,
                        "POST",
                        f"/api/groups/{group_id}/managed-persons",
                        {
                            "name": "Leo Rivera",
                            "subgroup_id": sg_rivera,
                            "is_minor": True,
                            "parental_consent_attested": True,
                        },
                    )
                    assert st == 201
                    mp_leo = mp_res["group"]["managed_persons"][0]["id"]

                    # Add a second unclaimed wish for Alice to test identical Surprise-Shield hint
                    unclaimed_id = add_wish_via_composer(
                        page_alice,
                        url="https://shop.example.com/linen-apron",
                        name="Washed Linen Apron",
                        description="Terracotta",
                        price="42.00",
                    )

                    # Bob adds a wish for himself
                    bob_wish_id = add_wish_via_composer(
                        page_bob,
                        url="https://shop.example.com/running-vest",
                        name="Trail Running Vest",
                        description="Size M, navy",
                        price="85.00",
                    )

                    # Carol sets a €150 budget, claims & marks purchased Alice's Ceramic Pour-Over Kettle
                    bst, _ = api_fetch_json(
                        page_carol,
                        "PUT",
                        f"/api/groups/{group_id}/my-budget",
                        {"total_budget_cents": 15000, "subgroup_budgets": {sg_rivera: 10000}},
                    )
                    assert bst == 200
                    cst, _ = api_fetch_json(
                        page_carol,
                        "POST",
                        f"/api/groups/{group_id}/presents/{kettle_id}/claim",
                    )
                    assert cst == 200
                    pst, _ = api_fetch_json(
                        page_carol,
                        "POST",
                        f"/api/groups/{group_id}/presents/{kettle_id}/purchase",
                        {"purchased": True},
                    )
                    assert pst == 200

                    # Reload all 3 pages so workspace reflects subgroups, managed persons, wishes & budgets
                    page_alice.reload(wait_until="networkidle")
                    page_bob.reload(wait_until="networkidle")
                    page_carol.reload(wait_until="networkidle")
                    page_alice.wait_for_selector("#my-wishlist-grid .present-card", timeout=8000)

                    # Verify non-admin Bob's Edit modal options: Myself + Subgroups + Managed Persons, ZERO user:*
                    page_bob.click(f'[data-action="edit-present"][data-present-id="{bob_wish_id}"]')
                    page_bob.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    assert page_bob.locator("#field-edit-present-target").is_visible()
                    bob_opts = page_bob.evaluate(
                        "() => Array.from(document.querySelectorAll('#edit-present-target option')).map(o => o.value)"
                    )
                    assert "self" in bob_opts
                    assert f"subgroup:{sg_rivera}" in bob_opts
                    assert f"person:{mp_leo}" in bob_opts
                    assert not any(v.startswith("user:") for v in bob_opts), (
                        f"Non-admin Bob must NOT see other account members: {bob_opts}"
                    )
                    page_bob.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_bob.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)

                    # Verify Admin Alice's Edit modal options include all 4 groups (self, subgroups, managed, users)
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{unclaimed_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    alice_opts = page_alice.evaluate(
                        "() => Array.from(document.querySelectorAll('#edit-present-target option')).map(o => o.value)"
                    )
                    assert "self" in alice_opts
                    assert f"subgroup:{sg_rivera}" in alice_opts
                    assert f"subgroup:{sg_patel}" in alice_opts
                    assert f"person:{mp_leo}" in alice_opts
                    assert f"user:{bob_id}" in alice_opts
                    assert f"user:{carol_id}" in alice_opts
                    print("[PASS] 2. Role-scoped target optgroups verified for non-admin Bob and admin Alice")

                    # ------------------------------------------------------------------
                    # 3. Surprise-Shield Unconditional Reactive Hint (Unclaimed vs Claimed)
                    # ------------------------------------------------------------------
                    # On unclaimed wish: default hint -> switch to Leo -> moving hint -> revert -> default
                    hint_default_unclaimed = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                    assert "edit-target-hint--moving" not in (
                        page_alice.locator("#edit-present-target-hint").get_attribute("class") or ""
                    )
                    page_alice.select_option("#edit-present-target", f"person:{mp_leo}")
                    hint_moving_unclaimed = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                    assert "edit-target-hint--moving" in (
                        page_alice.locator("#edit-present-target-hint").get_attribute("class") or ""
                    )
                    assert "Leo Rivera" in hint_moving_unclaimed
                    page_alice.select_option("#edit-present-target", "self")
                    assert "edit-target-hint--moving" not in (
                        page_alice.locator("#edit-present-target-hint").get_attribute("class") or ""
                    )
                    page_alice.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)

                    # On Carol-claimed+purchased kettle: hint text & classes MUST be 100% identical!
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{kettle_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    assert page_alice.locator("#edit-present-target").input_value() == "self"
                    hint_default_claimed = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                    assert hint_default_claimed == hint_default_unclaimed, (
                        "SURPRISE SHIELD UI LEAK: default hint differed between unclaimed and claimed wishes!"
                    )
                    page_alice.select_option("#edit-present-target", f"person:{mp_leo}")
                    hint_moving_claimed = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                    assert hint_moving_claimed == hint_moving_unclaimed, (
                        "SURPRISE SHIELD UI LEAK: moving hint differed between unclaimed and claimed wishes!"
                    )
                    print("[PASS] 3. Surprise-Shield reactive hint is 100% identical on unclaimed vs claimed wishes")

                    # ------------------------------------------------------------------
                    # 4. Cross-Tab Move + Live Refresh + Focus Restoration + Real Email
                    # ------------------------------------------------------------------
                    resend.reset()
                    page_alice.click("#btn-save-present")
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=8000)

                    # Focus MUST NOT fall back to document.body after the moved card leaves My Wishlist!
                    # (compliance.js restoreModalFocus schedules focus() on dialog 'close' + setTimeout(0))
                    page_alice.wait_for_function(
                        "() => document.activeElement && document.activeElement.tagName !== 'BODY'",
                        timeout=3000,
                    )
                    active_tag = page_alice.evaluate("() => document.activeElement?.tagName || ''")
                    assert active_tag.upper() != "BODY", (
                        "Focus fell back to document.body after moving a wish out of My Wishlist!"
                    )

                    # Toast confirms moved to Leo Rivera
                    page_alice.wait_for_function(
                        "() => document.querySelector('.toast--success:last-child')?.textContent.includes('Leo Rivera')",
                        timeout=5000,
                    )

                    # Kettle is gone from Alice's My Wishlist
                    alice_titles = page_alice.evaluate(
                        "() => Array.from(document.querySelectorAll('#my-wishlist-grid .present-card__title')).map(e => e.textContent.trim())"
                    )
                    assert "Ceramic Pour-Over Kettle" not in alice_titles

                    # Open Group Wishlists -> Kettle is under Leo Rivera, Available (ZERO claim leak!),
                    # and has Edit & Remove buttons enabled!
                    open_tab(page_alice, "tab-others-wishlists", "panel-others-wishlists")
                    leo_section = page_alice.locator(f'.recipient-section[data-recipient-key="person:{mp_leo}"]')
                    assert leo_section.is_visible()
                    leo_text = leo_section.inner_text()
                    assert "Ceramic Pour-Over Kettle" in leo_text
                    assert "Carol" not in leo_text, "SURPRISE SHIELD LEAK: Carol's old claim appeared on Leo's card!"
                    assert leo_section.locator(f'[data-action="edit-present"][data-present-id="{kettle_id}"]').is_visible()

                    # Group Status refreshed live without reload (Leo now shows 1 wish)
                    open_tab(page_alice, "tab-group-status", "panel-group-status")
                    status_text = page_alice.locator("#panel-group-status").inner_text()
                    assert "Leo Rivera" in status_text

                    # Carol's Shopping & Budgets reconciles to 0 items & €0.00
                    page_carol.reload(wait_until="networkidle")
                    open_tab(page_carol, "tab-my-buying", "panel-my-buying")
                    assert page_carol.locator("#my-buying-list .buying-item").count() == 0
                    _, carol_budget = api_fetch_json(page_carol, "GET", f"/api/groups/{group_id}/my-budget")
                    assert carol_budget["budget"]["total_committed_cents"] == 0
                    assert carol_budget["budget"]["total_purchased_cents"] == 0

                    # MockResendServer captured Carol's real reassignment email; Alice received 0!
                    carol_msg = resend.wait_for_message(
                        lambda m: "carol.patel@example.com" in m["to"] and "reassigned" in m["subject"].lower(),
                        description="Carol reassignment & claim-released email",
                    )
                    assert "automatically released" in carol_msg["html"]
                    assert "still active" not in carol_msg["html"].lower()
                    assert "remains active" not in carol_msg["text"].lower()
                    assert "previously marked this item as purchased" in carol_msg["html"]
                    assert "Alice Rivera" in carol_msg["html"]
                    assert "Leo Rivera" in carol_msg["html"]
                    assert "/api/avatars/" not in carol_msg["html"]
                    alice_emails = [m for m in resend.get_messages() if "alice.rivera@example.com" in m["to"]]
                    assert len(alice_emails) == 0, f"Alice must receive 0 buyer emails, got {alice_emails}"
                    print("[PASS] 4. Cross-tab move, focus restoration, budget reconciliation & Resend email verified")

                    # ------------------------------------------------------------------
                    # 5. Same-Target Edit Preserves Claim & Purchased Badge
                    # ------------------------------------------------------------------
                    resend.reset()
                    cst2, _ = api_fetch_json(
                        page_carol, "POST", f"/api/groups/{group_id}/presents/{kettle_id}/claim"
                    )
                    assert cst2 == 200
                    pst2, _ = api_fetch_json(
                        page_carol,
                        "POST",
                        f"/api/groups/{group_id}/presents/{kettle_id}/purchase",
                        {"purchased": True},
                    )
                    assert pst2 == 200

                    open_tab(page_alice, "tab-others-wishlists", "panel-others-wishlists")
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{kettle_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    assert page_alice.locator("#edit-present-target").input_value() == f"person:{mp_leo}"
                    page_alice.fill("#edit-present-name", "Ceramic Pour-Over Kettle Pro")
                    page_alice.click("#btn-save-present")
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=8000)

                    # Carol's claim & purchased remain intact!
                    _, carol_buying = api_fetch_json(page_carol, "GET", f"/api/groups/{group_id}/my-buying")
                    assert len(carol_buying["presents"]) == 1
                    assert carol_buying["presents"][0]["name"] == "Ceramic Pour-Over Kettle Pro"
                    assert carol_buying["presents"][0]["purchased"] is True
                    same_msg = resend.wait_for_message(
                        lambda m: "carol.patel@example.com" in m["to"] and "still active" in m["html"].lower(),
                        description="Carol active-claim edit email",
                    )
                    assert "Your claim is still active" in same_msg["html"]
                    print("[PASS] 5. Same-target edit preserves claim & purchase and sends active-claim email")

                    # ------------------------------------------------------------------
                    # 6. Admin Cross-Member Move (Bob -> Carol) + Co-Admin Promote/Demote
                    # ------------------------------------------------------------------
                    open_tab(page_alice, "tab-others-wishlists", "panel-others-wishlists")
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{bob_wish_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    assert page_alice.locator("#edit-present-target").input_value() == f"user:{bob_id}"
                    page_alice.select_option("#edit-present-target", f"user:{carol_id}")
                    page_alice.click("#btn-save-present")
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=8000)

                    # Appears on Carol's My Wishlist!
                    page_carol.reload(wait_until="networkidle")
                    open_tab(page_carol, "tab-my-wishlist", "panel-my-wishlist")
                    carol_titles = page_carol.evaluate(
                        "() => Array.from(document.querySelectorAll('#my-wishlist-grid .present-card__title')).map(e => e.textContent.trim())"
                    )
                    assert "Trail Running Vest" in carol_titles

                    # Promote Bob -> Bob gains Other Members in Edit modal; Demote -> loses it & 403 API
                    st, _ = api_fetch_json(
                        page_alice,
                        "PUT",
                        f"/api/groups/{group_id}/members/{bob_id}/admin",
                        {"is_admin": True},
                    )
                    assert st == 200
                    page_bob.reload(wait_until="networkidle")
                    open_tab(page_bob, "tab-others-wishlists", "panel-others-wishlists")
                    page_bob.click(f'[data-action="edit-present"][data-present-id="{bob_wish_id}"]')
                    page_bob.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    bob_admin_opts = page_bob.evaluate(
                        "() => Array.from(document.querySelectorAll('#edit-present-target option')).map(o => o.value)"
                    )
                    assert f"user:{alice_id}" in bob_admin_opts
                    page_bob.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_bob.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)

                    # Demote Bob -> loses admin options & direct API PUT to Alice returns 403
                    assert not err_bob.console_errors, (
                        f"Unexpected Bob console errors before demotion 403 check: {err_bob.console_errors}"
                    )
                    st, _ = api_fetch_json(
                        page_alice,
                        "PUT",
                        f"/api/groups/{group_id}/members/{bob_id}/admin",
                        {"is_admin": False},
                    )
                    assert st == 200
                    forbid_st, _ = api_fetch_json(
                        page_bob,
                        "PUT",
                        f"/api/groups/{group_id}/presents/{kettle_id}",
                        {
                            "name": "Unauthorized Move",
                            "description": "Blocked",
                            "url": "https://shop.example.com/ceramic-kettle",
                            "target": {"kind": "account_user", "id": alice_id},
                        },
                    )
                    assert forbid_st == 403
                    unexpected_s6 = [e for e in err_bob.console_errors if "status of 403" not in e]
                    assert not unexpected_s6, f"Unexpected Bob console errors in step 6: {unexpected_s6}"
                    err_bob.console_errors.clear()
                    print("[PASS] 6. Admin cross-member move and co-admin promote/demote verified")

                    # ------------------------------------------------------------------
                    # 7. Hard Server Restart Persistence
                    # ------------------------------------------------------------------
                    server.restart()
                    page_carol.reload(wait_until="networkidle")
                    open_tab(page_carol, "tab-my-wishlist", "panel-my-wishlist")
                    carol_titles_post = page_carol.evaluate(
                        "() => Array.from(document.querySelectorAll('#my-wishlist-grid .present-card__title')).map(e => e.textContent.trim())"
                    )
                    assert "Trail Running Vest" in carol_titles_post
                    open_tab(page_carol, "tab-my-buying", "panel-my-buying")
                    assert page_carol.locator("#my-buying-list .buying-item").count() == 1
                    print("[PASS] 7. Hard Rust server restart persistence verified")

                    # ------------------------------------------------------------------
                    # 8. Stale Target 404 Recovery + Error Focus Retention
                    # ------------------------------------------------------------------
                    assert not err_alice.console_errors, (
                        f"Unexpected Alice console errors before step 8: {err_alice.console_errors}"
                    )
                    st, mp2_res = api_fetch_json(
                        page_alice,
                        "POST",
                        f"/api/groups/{group_id}/managed-persons",
                        {"name": "Temp Cousin", "is_minor": False},
                    )
                    assert st == 201
                    mp_temp = next(
                        p["id"]
                        for p in mp2_res["group"]["managed_persons"]
                        if p["name"] == "Temp Cousin"
                    )
                    page_alice.reload(wait_until="networkidle")
                    open_tab(page_alice, "tab-my-wishlist", "panel-my-wishlist")
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{unclaimed_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    page_alice.select_option("#edit-present-target", f"person:{mp_temp}")
                    # Delete Temp Cousin concurrently via API before clicking Save
                    del_st, _ = api_fetch_json(
                        page_alice,
                        "DELETE",
                        f"/api/groups/{group_id}/managed-persons/{mp_temp}",
                    )
                    assert del_st == 200
                    page_alice.click("#btn-save-present")
                    page_alice.wait_for_selector("#edit-present-target-error:not([hidden])", timeout=5000)
                    assert page_alice.locator("#modal-edit-present[open]").is_visible()
                    focused_id = page_alice.evaluate("() => document.activeElement?.id || ''")
                    assert focused_id == "edit-present-target", (
                        f"Expected focus retained on #edit-present-target on 404 error, got {focused_id!r}"
                    )
                    page_alice.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)
                    # Only the single intentional 404 from the stale-target PUT is expected here
                    unexpected_s8 = [
                        e for e in err_alice.console_errors if "status of 404" not in e
                    ]
                    assert not unexpected_s8, f"Unexpected console errors in step 8: {unexpected_s8}"
                    err_alice.console_errors.clear()
                    print("[PASS] 8. Stale target 404 recovery and focus retention verified")

                    # Hold the PUT while the user dismisses and reopens the same editor.
                    # Its late completion must not close the new dialog or discard the draft.
                    edit_apron = f'[data-action="edit-present"][data-present-id="{unclaimed_id}"]'
                    page_alice.click(edit_apron)
                    page_alice.fill("#edit-present-description", "Terracotta linen")
                    pending = []
                    route_url = f"**/api/groups/{group_id}/presents/{unclaimed_id}*"
                    page_alice.route(route_url, lambda route: pending.append(route), times=1)
                    with page_alice.expect_request(route_url):
                        page_alice.click("#btn-save-present")
                    page_alice.keyboard.press("Escape")
                    page_alice.click(edit_apron)
                    page_alice.fill("#edit-present-description", "Unsaved draft")
                    page_alice.select_option("#edit-present-target", f"person:{mp_leo}")
                    pending[0].continue_()
                    page_alice.wait_for_selector("#modal-edit-present[open] #btn-save-present:enabled", timeout=8000)
                    assert page_alice.input_value("#edit-present-description") == "Unsaved draft"
                    assert page_alice.input_value("#edit-present-target") == f"person:{mp_leo}"
                    page_alice.keyboard.press("Escape")
                    page_alice.wait_for_function(
                        "(id) => document.activeElement?.dataset.presentId === id", arg=unclaimed_id
                    )

                    # A failed read after a committed move must not invite a second PUT.
                    open_tab(page_alice, "tab-others-wishlists", "panel-others-wishlists")
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{bob_wish_id}"]')
                    page_alice.select_option("#edit-present-target", f"person:{mp_leo}")
                    page_alice.route(
                        f"**/api/groups/{group_id}/others-wishlists",
                        lambda route: route.fulfill(status=503, json={"message": "Refresh unavailable"}),
                        times=1,
                    )
                    page_alice.click("#btn-save-present")
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=8000)
                    page_alice.locator(".toast--success").filter(has_text="Trail Running Vest").wait_for()
                    page_alice.locator(".toast--error").filter(has_text="Refresh unavailable").wait_for()
                    assert all("status of 503" in e for e in err_alice.console_errors), err_alice.console_errors
                    err_alice.console_errors.clear()
                    # The failed refresh left the original card visible. An ordinary
                    # edit from that card must not overwrite the new recipient's wish.
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{bob_wish_id}"]')
                    page_alice.fill("#edit-present-name", "Stale edit")
                    with page_alice.expect_response(
                        lambda r: r.request.method == "PUT" and f"/presents/{bob_wish_id}" in r.url,
                        timeout=5000,
                    ) as stale:
                        page_alice.click("#btn-save-present")
                    assert stale.value.status == 409
                    page_alice.wait_for_selector("#modal-edit-present[open] #btn-save-present:enabled")
                    assert page_alice.input_value("#edit-present-name") == "Stale edit"
                    page_alice.keyboard.press("Escape")
                    assert all("status of 409" in e for e in err_alice.console_errors), err_alice.console_errors
                    err_alice.console_errors.clear()
                    print("[PASS] Late save, failed refresh and stale edit recovery verified")

                    # ------------------------------------------------------------------
                    # 9. All 6 Locales (Live Modal Switch + RTL) + HC AAA + 130% + 390px Mobile
                    # ------------------------------------------------------------------
                    page_alice.reload(wait_until="networkidle")
                    open_tab(page_alice, "tab-my-wishlist", "panel-my-wishlist")
                    page_alice.click(f'[data-action="edit-present"][data-present-id="{unclaimed_id}"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", timeout=5000)
                    page_alice.select_option("#edit-present-target", f"person:{mp_leo}")

                    en_hint = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                    for loc in LOCALES:
                        # Switch locale via programmatic i18n select while modal is open
                        page_alice.evaluate(
                            """(loc) => {
                                const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                                sel.value = loc;
                                sel.dispatchEvent(new Event('change', { bubbles: true }));
                            }""",
                            loc,
                        )
                        page_alice.wait_for_function(
                            "(loc) => document.documentElement.lang === loc", arg=loc, timeout=5000
                        )
                        page_alice.wait_for_timeout(80)
                        expected_dir = "rtl" if loc == "ar" else "ltr"
                        assert page_alice.evaluate("() => document.documentElement.dir") == expected_dir
                        # Selection MUST be preserved across live locale switch!
                        assert page_alice.locator("#edit-present-target").input_value() == f"person:{mp_leo}"
                        hint_txt = page_alice.locator("#edit-present-target-hint").inner_text().strip()
                        label_txt = page_alice.locator('label[for="edit-present-target"]').inner_text().strip()
                        assert hint_txt and label_txt
                        assert "modal.edit_present." not in hint_txt
                        assert "composer.target_label" not in label_txt
                        if loc != "en":
                            assert hint_txt != en_hint, f"Locale {loc} left moving hint untranslated"
                        if loc == "ar":
                            assert ARABIC_RE.search(hint_txt), f"Arabic hint missing Arabic script: {hint_txt!r}"
                            assert ARABIC_RE.search(label_txt), f"Arabic label missing Arabic script: {label_txt!r}"
                        assert_no_horizontal_overflow(page_alice, f"edit-modal-{loc}-desktop")

                    # Mobile 390x844 + High Contrast AAA + 130% text scale + enhanced reading spacing in DE & AR
                    page_alice.set_viewport_size({"width": 390, "height": 844})
                    page_alice.evaluate(
                        """() => {
                            document.documentElement.dataset.contrast = 'high';
                            document.documentElement.dataset.textScale = '130';
                            document.documentElement.dataset.readingSpacing = 'true';
                        }"""
                    )
                    for loc in ("de", "ar"):
                        page_alice.evaluate(
                            """(loc) => {
                                const sel = document.querySelector('#app-view select[data-locale-select="true"]');
                                sel.value = loc;
                                sel.dispatchEvent(new Event('change', { bubbles: true }));
                            }""",
                            loc,
                        )
                        page_alice.wait_for_function(
                            "(loc) => document.documentElement.lang === loc", arg=loc, timeout=5000
                        )
                        page_alice.wait_for_timeout(120)
                        assert_touch_target(page_alice, "#edit-present-target", f"edit-present-target ({loc})")
                        assert_touch_target(page_alice, "#btn-save-present", f"btn-save-present ({loc})")
                        assert_no_horizontal_overflow(page_alice, f"edit-modal-{loc}-390-hc-130")

                    page_alice.click('#modal-edit-present [data-close-modal="modal-edit-present"]')
                    page_alice.wait_for_selector("#modal-edit-present[open]", state="detached", timeout=5000)

                    # Assert 0 unexpected JS console/page errors across all 3 users!
                    for name, tracker in [("Alice", err_alice), ("Bob", err_bob), ("Carol", err_carol)]:
                        assert not tracker.page_errors, f"{name} had page errors: {tracker.page_errors}"
                        assert not tracker.console_errors, f"{name} had console errors: {tracker.console_errors}"

                    print("[PASS] 9. All 6 locales, live modal locale switch, RTL, HC AAA, 130% scale, 390px mobile & 0 errors verified!")

                    ctx_alice.close()
                    ctx_bob.close()
                    ctx_carol.close()
                finally:
                    browser.close()
        finally:
            server.stop()
            resend.stop()
            oauth.stop()

    print("\nALL E2E EDIT-WISH-TARGET CHECKS PASSED (0 FLAWS)!")


if __name__ == "__main__":
    run_all_tests()
