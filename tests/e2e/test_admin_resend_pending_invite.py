#!/usr/bin/env python3
"""
End-to-End Playwright Verification for Admin Resend Invitation to Pending (Waiting-for-Sign-In) Users.

Exercises the REAL compiled Rust server (`apresentforall`), local Mock Google OAuth2 + PKCE IdP,
local Mock Resend REST API server, and Chromium browser across:
  1. Initial add with `send_invite=True`:
     - Real email delivered immediately, "Last invited ..." renders immediately,
       immediate Resend click triggers localized cooldown without duplicate send.
  2. Initial add with `send_invite=False`:
     - Shows "No invitation email sent yet" metadata.
     - Shows enabled "Resend Invite" button (first action, >= 44x44px, WCAG 2.5.3 Label-in-Name).
     - Email renders inside <span class="person-row__email" dir="ltr">.
  3. Admin resends invitation in People & Families:
     - In-flight state sets `aria-disabled="true"`, `aria-busy="true"`, locks Remove button,
       and preserves keyboard focus without dropping to `document.body`.
     - Real email delivered to Mock Resend with circle invite link & zero avatar URLs.
     - Success toast shown, metadata updates to "Last invited ...", focus preserved on button.
     - Immediate second click triggers localized cooldown toast without trapping focus.
  4. Admin resends invitation directly from Group Status tab:
     - Pending row in Group Status shows compact "Resend Invite" button for admin.
     - ZERO email address, invite metadata, claims, or budgets exposed in Group Status DOM
       OR `/api/groups/{id}/status` wire JSON.
     - Clicking resend delivers real email via Mock Resend and preserves keyboard focus.
  5. Role-based UI, GDPR metadata minimization & API isolation:
     - Non-admin member (Bob) sees NO "Resend Invite" button in People & Families OR Group Status,
       and sees NO "Last invited" / "No invitation email sent yet" metadata (GDPR Art. 5(1)(c)).
     - Direct API POST by Bob returns 403 forbidden.
     - Promoting Bob to co-admin grants him Resend Invite controls in both tabs.
  6. Hard Rust server restart persistence (flake-free):
     - "Last invited ..." timestamp persists across full server restart.
     - Persisted cooldown on a freshly-invited pending member blocks co-admin Bob (429) after restart.
     - Demoting Bob mid-session revokes his Resend Invite buttons in both tabs & returns 403 on API.
  7. Error & concurrency UI recovery:
     - Upstream 502 error shows error toast, re-enables button, leaves "No invitation email sent yet"
       intact, and allows clean retry once upstream recovers.
     - Concurrent removal 404 reloads workspace, removes stale row, shows info toast, and moves
       keyboard focus cleanly to the section heading (never `document.body`).
     - TOCTOU 200 OK where pending member disappeared mid-send cleanly re-renders People & Families
       and refreshes Group Status with ZERO page errors.
  8. Unconfigured mail server (`MAIL_PROVIDER=disabled`):
     - Admin sees `#pending-members-mail-hint` explanation banner and disabled Resend Invite button
       linked via `aria-describedby="pending-members-mail-hint"`.
     - Group Status stays clean (omits disabled resend button on pending rows).
     - Arabic RTL hint renders real Arabic text, `dir="rtl"`, zero raw keys, and 0px overflow.
  9. 6-locale parity (`en`, `es`, `ca`, `fr`, `de`, `ar` RTL), High Contrast AAA,
     130% text scale + enhanced reading spacing, 390x844 mobile (0px horizontal overflow,
     >= 44x44px touch targets, WCAG 2.5.3 Label-in-Name), and 0 unexpected console/page errors.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Page, Route, sync_playwright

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

EXPECTED_RESEND_KEY = "fake-e2e-resend-key-pending"
LOCALES = ("en", "es", "ca", "fr", "de", "ar")
ARABIC_RE = re.compile(r"[\u0600-\u06FF]")


def switch_locale(page: Page, locale: str) -> None:
    page.select_option('#app-view select[data-locale-select="true"]', locale)
    page.wait_for_function("(loc) => document.documentElement.lang === loc", arg=locale, timeout=5000)
    page.wait_for_timeout(100)


def open_people_tab(page: Page) -> None:
    page.click("#tab-people-families")
    page.wait_for_selector("#panel-people-families", state="visible", timeout=5000)


def open_status_tab(page: Page) -> None:
    page.click("#tab-group-status")
    page.wait_for_selector("#panel-group-status", state="visible", timeout=5000)


def assert_touch_target(page: Page, selector: str, label: str) -> None:
    box = page.locator(selector).first.bounding_box()
    assert box is not None, f"Missing bounding box for {label} ({selector})"
    assert box["width"] >= 44.0 and box["height"] >= 44.0, (
        f"{label} touch target too small: {box['width']:.1f}x{box['height']:.1f}px (need >= 44x44)"
    )


def assert_label_in_name(page: Page, selector: str, label: str) -> None:
    info = page.locator(selector).first.evaluate(
        """(el) => ({
            visible: (el.innerText || '').trim(),
            aria: (el.getAttribute('aria-label') || '').trim(),
        })"""
    )
    assert info["visible"], f"{label}: empty visible text"
    assert info["aria"].startswith(info["visible"]), (
        f"{label} failed WCAG 2.5.3 Label-in-Name: aria-label={info['aria']!r} "
        f"does not start with visible={info['visible']!r}"
    )


def create_group_via_ui(page: Page, name: str) -> str:
    page.click("#btn-create-group-empty, #btn-new-group")
    page.wait_for_selector("#modal-create-group[open]", timeout=5000)
    page.fill("#input-group-name", name)
    page.click("#btn-submit-group")
    page.wait_for_selector("#workspace-view:not([hidden])", timeout=8000)
    code = page.locator("#group-invite-code").inner_text().strip()
    assert code, "Expected non-empty invite code"
    return code


def join_group_via_ui(page: Page, invite_code: str) -> None:
    page.click("#btn-join-group-empty, #btn-join-group")
    page.wait_for_selector("#modal-join-group[open]", timeout=5000)
    page.fill("#input-invite-code", invite_code)
    page.click("#btn-submit-join")
    page.wait_for_selector("#workspace-view:not([hidden])", timeout=8000)


def add_pending_member_via_ui(
    page: Page,
    *,
    email: str,
    name: str,
    send_invite: bool,
    make_admin: bool = False,
) -> None:
    open_people_tab(page)
    page.click("#btn-admin-add-member")
    page.wait_for_selector("#modal-admin-add-member[open]", timeout=5000)
    page.fill("#input-admin-member-email", email)
    page.fill("#input-admin-member-name", name)
    admin_cb = page.locator("#input-admin-member-is-admin")
    if admin_cb.is_checked() != make_admin:
        admin_cb.click()
    invite_cb = page.locator("#input-admin-member-send-invite")
    if not invite_cb.is_disabled() and invite_cb.is_checked() != send_invite:
        invite_cb.click()
    page.click("#btn-submit-admin-add-member")
    page.wait_for_selector("#modal-admin-add-member", state="hidden", timeout=8000)
    page.locator(f'#pending-members-list .person-row:has-text("{name}")').wait_for(
        state="visible", timeout=8000
    )


def run_configured_mail_suite() -> None:
    print("\n=== Phase 1: Configured Mail (Resend) E2E Suite ===")
    with tempfile.TemporaryDirectory(prefix="apfa_e2e_resend_pending_") as tmp:
        data_dir = Path(tmp) / "data"
        oauth = MockGoogleOAuthServer().start()
        resend = MockResendServer(expected_api_key=EXPECTED_RESEND_KEY).start()
        mail_env = {
            "MAIL_PROVIDER": "resend",
            "RESEND_API_KEY": EXPECTED_RESEND_KEY,
            "RESEND_API_BASE_URL": resend.base_url,
            "MAIL_FROM": "A Present For All <gifts@example.com>",
            "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
        }
        server = MailRustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
            extra_env=mail_env,
        ).start()

        try:
            with sync_playwright() as pw:
                browser = launch_chromium(pw)
                ctx_alice = create_context(browser, viewport={"width": 1440, "height": 900})
                ctx_bob = create_context(browser, viewport={"width": 1440, "height": 900})
                page_alice = ctx_alice.new_page()
                page_bob = ctx_bob.new_page()
                err_alice = PageErrorTracker(page_alice)
                err_bob = PageErrorTracker(page_bob)

                # 1. Alice creates group; Bob joins as non-admin member
                sign_in_via_google_oauth(page_alice, server.base_url, "alice", "Alice Rivera")
                dismiss_cookie_banner(page_alice)
                invite_code = create_group_via_ui(page_alice, "Winter Resend Circle")

                sign_in_via_google_oauth(page_bob, server.base_url, "bob", "Bob Chen")
                dismiss_cookie_banner(page_bob)
                join_group_via_ui(page_bob, invite_code)

                # Clear automatic MemberJoined email so counts reflect invites cleanly
                resend.reset()

                # 2. Initial add WITH send_invite=True -> immediate email + "Last invited" + immediate cooldown
                add_pending_member_via_ui(
                    page_alice,
                    email="frank@example.com",
                    name="Frank Initial",
                    send_invite=True,
                )
                frank_msg = resend.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and "frank@example.com" in m["to"],
                    description="Frank initial invite email",
                )
                assert f"/?invite={invite_code}" in frank_msg["html"]
                frank_row_sel = '#pending-members-list .person-row:has-text("Frank Initial")'
                frank_row = page_alice.locator(frank_row_sel)
                assert "Last invited" in frank_row.inner_text(), "Initial send_invite=True must show Last invited immediately"
                assert "No invitation email sent yet" not in frank_row.inner_text()

                frank_resend_sel = f'{frank_row_sel} button[data-action="resend-pending-invite"]'
                page_alice.locator(frank_resend_sel).click()
                page_alice.locator('.toast:has-text("An invitation was just sent to Frank Initial. Please wait")').wait_for(
                    state="visible", timeout=5000
                )
                assert len(resend.get_messages()) == 1, "Initial add invite must activate resend cooldown"

                # 3. Alice adds Dave & Eve WITHOUT sending initial email
                add_pending_member_via_ui(
                    page_alice,
                    email="dave@example.com",
                    name="Dave Waiting",
                    send_invite=False,
                )
                add_pending_member_via_ui(
                    page_alice,
                    email="eve@example.com",
                    name="Eve Status",
                    send_invite=False,
                    make_admin=True,
                )
                assert len(resend.get_messages()) == 1, "Expected no extra emails when send_invite=False"

                # Verify hint is hidden when mail is configured
                assert page_alice.locator("#pending-members-mail-hint").is_hidden()

                # Verify Dave's row metadata, LTR email span, button order, >=44px, Label-in-Name
                dave_row_sel = '#pending-members-list .person-row:has-text("Dave Waiting")'
                dave_row = page_alice.locator(dave_row_sel)
                assert "No invitation email sent yet" in dave_row.inner_text()
                assert dave_row.locator('.person-row__email[dir="ltr"]').inner_text().strip() == "dave@example.com"

                dave_resend_sel = f'{dave_row_sel} button[data-action="resend-pending-invite"]'
                dave_remove_sel = f'{dave_row_sel} button[data-action="remove-pending-member"]'
                assert page_alice.locator(dave_resend_sel).is_enabled()
                assert_touch_target(page_alice, dave_resend_sel, "People Resend Invite button")
                assert_label_in_name(page_alice, dave_resend_sel, "People Resend Invite button")

                # Verify Resend Invite is the FIRST action button on the pending row
                first_action = dave_row.locator(".person-row__actions button").first.get_attribute("data-action")
                assert first_action == "resend-pending-invite", f"Expected first action resend, got {first_action}"

                # 4. Focus & click Resend Invite for Dave, inspecting in-flight aria-disabled/aria-busy/Remove lock
                held_routes: list[Route] = []

                def hold_dave_resend_once(route: Route) -> None:
                    held_routes.append(route)

                page_alice.route("**/pending-members/*/resend-invite", hold_dave_resend_once, times=1)
                page_alice.locator(dave_resend_sel).focus()
                with page_alice.expect_request("**/pending-members/*/resend-invite"):
                    page_alice.locator(dave_resend_sel).click()
                page_alice.wait_for_function(
                    """() => {
                        const el = document.activeElement;
                        return el?.dataset?.action === 'resend-pending-invite' && el.getAttribute('aria-busy') === 'true';
                    }""",
                    timeout=5000,
                )

                in_flight_btn = page_alice.locator(dave_resend_sel).evaluate(
                    """(btn) => ({
                        ariaDisabled: btn.getAttribute('aria-disabled'),
                        ariaBusy: btn.getAttribute('aria-busy'),
                        nativeDisabled: btn.disabled,
                        focusedAction: document.activeElement?.dataset?.action,
                        focusedLabel: document.activeElement?.dataset?.pendingLabel,
                    })"""
                )
                remove_disabled = page_alice.locator(dave_remove_sel).evaluate("(btn) => btn.disabled")
                assert in_flight_btn["ariaDisabled"] == "true", f"Expected aria-disabled=true in-flight: {in_flight_btn}"
                assert in_flight_btn["ariaBusy"] == "true", f"Expected aria-busy=true in-flight: {in_flight_btn}"
                assert in_flight_btn["nativeDisabled"] is False, "Button must stay natively focusable while in flight"
                assert remove_disabled is True, "Remove button must be locked while resend is in flight"
                assert in_flight_btn["focusedAction"] == "resend-pending-invite"
                assert in_flight_btn["focusedLabel"] == "Dave Waiting"
                assert len(held_routes) == 1, "Expected exactly one held resend route"
                held_routes[0].continue_()

                dave_msg = resend.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and "dave@example.com" in m["to"],
                    description="Dave resend invite email",
                )
                assert f"/?invite={invite_code}" in dave_msg["html"]
                assert "/api/avatars/" not in dave_msg["html"]

                page_alice.locator('.toast:has-text("Invitation resent to Dave Waiting.")').wait_for(
                    state="visible", timeout=5000
                )
                dave_row.locator('.person-row__meta:has-text("Last invited")').wait_for(
                    state="visible", timeout=5000
                )
                assert page_alice.locator(dave_remove_sel).is_enabled(), "Remove button must unlock after resend finishes"
                # Focus must remain on Dave's resend button after targeted re-render
                focused_action = page_alice.evaluate(
                    "() => ({ action: document.activeElement?.dataset?.action, label: document.activeElement?.dataset?.pendingLabel })"
                )
                assert focused_action == {"action": "resend-pending-invite", "label": "Dave Waiting"}, (
                    f"Focus not preserved after resend: {focused_action}"
                )

                # Immediate second click -> localized cooldown toast (no error crash, no extra email)
                page_alice.locator(dave_resend_sel).click()
                page_alice.locator('.toast:has-text("An invitation was just sent to Dave Waiting. Please wait")').wait_for(
                    state="visible", timeout=5000
                )
                assert len(resend.get_messages()) == 2, "Cooldown must block second immediate email"

                # 5. Group Status tab: Admin sees Resend Invite on pending rows with ZERO wire or DOM email/meta leak
                open_status_tab(page_alice)
                status_text = page_alice.locator("#panel-group-status").inner_text()
                assert "dave@example.com" not in status_text
                assert "eve@example.com" not in status_text
                assert "frank@example.com" not in status_text

                status_wire_json = page_alice.evaluate(
                    """async () => {
                        const groupsRes = await fetch('/api/groups', { headers: { 'X-Requested-With': 'fetch' } });
                        const gid = (await groupsRes.json()).groups[0].id;
                        const statusRes = await fetch(`/api/groups/${gid}/status`, { headers: { 'X-Requested-With': 'fetch' } });
                        return await statusRes.json();
                    }"""
                )
                status_obj = status_wire_json.get("status")
                assert isinstance(status_obj, dict), f"Missing status envelope: {status_wire_json}"
                all_pending_wire = list(status_obj.get("unassigned", {}).get("pending_members", []))
                for sg in status_obj.get("subgroups", []):
                    all_pending_wire.extend(sg.get("pending_members", []))
                assert len(all_pending_wire) == 3, (
                    f"Expected 3 pending members in /status wire JSON, got {all_pending_wire}"
                )
                pending_wire_str = json.dumps(all_pending_wire)
                for forbidden in ("@", '"email"', '"last_invited_at"', '"invite_sent_count"', '"claim"', '"budget"'):
                    assert forbidden not in pending_wire_str, (
                        f"Group Status wire JSON leaked forbidden token {forbidden!r}: {pending_wire_str}"
                    )

                eve_status_btn_sel = '#panel-group-status button[data-action="resend-pending-invite"][data-pending-label="Eve Status"]'
                page_alice.locator(eve_status_btn_sel).wait_for(state="visible", timeout=5000)
                assert_touch_target(page_alice, eve_status_btn_sel, "Group Status Resend Invite button")
                assert_label_in_name(page_alice, eve_status_btn_sel, "Group Status Resend Invite button")

                page_alice.locator(eve_status_btn_sel).focus()
                page_alice.locator(eve_status_btn_sel).click()
                eve_msg = resend.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and "eve@example.com" in m["to"],
                    description="Eve resend invite email from Group Status",
                )
                assert f"/?invite={invite_code}" in eve_msg["html"]
                page_alice.locator('.toast:has-text("Invitation resent to Eve Status.")').wait_for(
                    state="visible", timeout=5000
                )
                status_focus = page_alice.evaluate(
                    "() => ({ action: document.activeElement?.dataset?.action, label: document.activeElement?.dataset?.pendingLabel, inStatus: Boolean(document.activeElement?.closest('#panel-group-status')) })"
                )
                assert status_focus == {
                    "action": "resend-pending-invite",
                    "label": "Eve Status",
                    "inStatus": True,
                }, f"Focus not preserved on Group Status resend button: {status_focus}"

                # 6. Non-admin Bob: ZERO Resend buttons, ZERO invite metadata (GDPR minimization), 403 on API
                page_bob.reload(wait_until="networkidle")
                open_people_tab(page_bob)
                bob_pending_section = page_bob.locator("#pending-members-list")
                bob_pending_section.locator('.person-row:has-text("Dave Waiting")').wait_for(
                    state="visible", timeout=5000
                )
                bob_pending_text = bob_pending_section.inner_text()
                assert "Last invited" not in bob_pending_text, "Non-admin Bob must not see Last invited metadata"
                assert "No invitation email sent yet" not in bob_pending_text, (
                    "Non-admin Bob must not see invitation status metadata"
                )
                assert bob_pending_section.locator('button[data-action="resend-pending-invite"]').count() == 0
                assert page_bob.locator("#pending-members-mail-hint").is_hidden()

                open_status_tab(page_bob)
                page_bob.locator('#panel-group-status .status-member-row--pending:has-text("Dave Waiting")').wait_for(
                    state="visible", timeout=5000
                )
                assert page_bob.locator('#panel-group-status button[data-action="resend-pending-invite"]').count() == 0

                # Direct API POST by non-admin Bob returns 403 forbidden
                open_people_tab(page_alice)
                dave_pending_id = page_alice.locator(dave_resend_sel).get_attribute("data-pending-id")
                assert dave_pending_id
                bob_api_status = page_bob.evaluate(
                    """async (pid) => {
                        const groupsRes = await fetch('/api/groups', { headers: { 'X-Requested-With': 'fetch' } });
                        const gid = (await groupsRes.json()).groups[0].id;
                        const res = await fetch(`/api/groups/${gid}/pending-members/${pid}/resend-invite`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
                            body: JSON.stringify({}),
                        });
                        return res.status;
                    }""",
                    dave_pending_id,
                )
                assert bob_api_status == 403, f"Expected 403 for non-admin Bob, got {bob_api_status}"

                # 7. Promote Bob to co-admin -> Bob sees Resend Invite buttons in both tabs
                page_alice.locator('#people-list .person-row:has-text("Bob") button[data-action="toggle-member-admin"]').click()
                page_alice.locator('.toast:has-text("Granted Group Admin role")').wait_for(state="visible", timeout=5000)

                page_bob.reload(wait_until="networkidle")
                open_people_tab(page_bob)
                assert page_bob.locator('#pending-members-list button[data-action="resend-pending-invite"]').count() == 3
                open_status_tab(page_bob)
                assert page_bob.locator('#panel-group-status button[data-action="resend-pending-invite"]').count() == 3

                # 8. Hard server restart persistence (flake-free: freshly invite Grace right before restart!)
                add_pending_member_via_ui(
                    page_alice,
                    email="grace@example.com",
                    name="Grace Restart",
                    send_invite=True,
                )
                resend.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and "grace@example.com" in m["to"],
                    description="Grace fresh pre-restart invite",
                )
                msgs_before_restart = len(resend.get_messages())

                server.restart()
                page_bob.reload(wait_until="networkidle")
                open_people_tab(page_bob)
                bob_dave_row = page_bob.locator('#pending-members-list .person-row:has-text("Dave Waiting")')
                bob_dave_row.wait_for(state="visible", timeout=8000)
                assert "Last invited" in bob_dave_row.inner_text(), (
                    "Dave's Last invited metadata must persist across server restart"
                )

                bob_grace_row = page_bob.locator('#pending-members-list .person-row:has-text("Grace Restart")')
                assert "Last invited" in bob_grace_row.inner_text()
                bob_grace_row.locator('button[data-action="resend-pending-invite"]').click()
                page_bob.locator('.toast:has-text("An invitation was just sent to Grace Restart. Please wait")').wait_for(
                    state="visible", timeout=5000
                )
                assert len(resend.get_messages()) == msgs_before_restart, (
                    "Persisted cooldown must block co-admin Bob immediately after restart"
                )

                # 9. Demote Bob mid-session -> resend buttons vanish & API returns 403
                page_alice.reload(wait_until="networkidle")
                open_people_tab(page_alice)
                page_alice.locator('#people-list .person-row:has-text("Bob") button[data-action="toggle-member-admin"]').click()
                page_alice.locator('.toast:has-text("Removed Group Admin role")').wait_for(state="visible", timeout=5000)

                # Bob still has stale UI button -> clicking triggers 403 & workspace reload, hiding resend buttons
                bob_grace_row.locator('button[data-action="resend-pending-invite"]').click()
                page_bob.wait_for_function(
                    "() => document.querySelectorAll('#pending-members-list button[data-action=\"resend-pending-invite\"]').length === 0",
                    timeout=6000,
                )
                open_status_tab(page_bob)
                assert page_bob.locator('#panel-group-status button[data-action="resend-pending-invite"]').count() == 0

                # 10. Upstream 502 error recovery -> error toast, button re-enabled, metadata intact, retry succeeds
                add_pending_member_via_ui(
                    page_alice,
                    email="hannah@example.com",
                    name="Hannah Fail",
                    send_invite=False,
                )
                hannah_row_sel = '#pending-members-list .person-row:has-text("Hannah Fail")'
                hannah_btn_sel = f'{hannah_row_sel} button[data-action="resend-pending-invite"]'

                def fail_502_once(route: Route) -> None:
                    route.fulfill(
                        status=502,
                        content_type="application/json",
                        body=json.dumps({
                            "error": "external_service_error",
                            "message": "An upstream service request failed. Please try again.",
                        }),
                    )

                page_alice.route("**/pending-members/*/resend-invite", fail_502_once, times=1)
                page_alice.locator(hannah_btn_sel).click()
                page_alice.locator('.toast--error:has-text("An upstream service request failed. Please try again.")').wait_for(
                    state="visible", timeout=5000
                )
                assert page_alice.locator(hannah_btn_sel).is_enabled()
                assert page_alice.locator(hannah_btn_sel).get_attribute("aria-busy") in (None, "false")
                assert page_alice.locator(hannah_btn_sel).get_attribute("aria-disabled") is None
                assert "No invitation email sent yet" in page_alice.locator(hannah_row_sel).inner_text()

                # Retry succeeds cleanly
                page_alice.locator(hannah_btn_sel).click()
                resend.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and "hannah@example.com" in m["to"],
                    description="Hannah retry resend invite",
                )
                page_alice.locator(f'{hannah_row_sel} .person-row__meta:has-text("Last invited")').wait_for(
                    state="visible", timeout=5000
                )

                # 11. Concurrent removal 404 UI recovery -> stale row removed, info toast, focus moves to heading
                add_pending_member_via_ui(
                    page_alice,
                    email="ivan@example.com",
                    name="Ivan Gone",
                    send_invite=False,
                )
                ivan_row_sel = '#pending-members-list .person-row:has-text("Ivan Gone")'
                ivan_btn_sel = f'{ivan_row_sel} button[data-action="resend-pending-invite"]'
                ivan_pending_id = page_alice.locator(ivan_btn_sel).get_attribute("data-pending-id")
                assert ivan_pending_id

                # Delete Ivan via API behind the UI's back so the DOM still holds a stale row
                del_status = page_alice.evaluate(
                    """async (pid) => {
                        const groupsRes = await fetch('/api/groups', { headers: { 'X-Requested-With': 'fetch' } });
                        const gid = (await groupsRes.json()).groups[0].id;
                        const res = await fetch(`/api/groups/${gid}/pending-members/${pid}`, {
                            method: 'DELETE',
                            headers: { 'X-Requested-With': 'fetch' },
                        });
                        return res.status;
                    }""",
                    ivan_pending_id,
                )
                assert del_status in (200, 204), f"Expected 200/204 deleting Ivan, got {del_status}"

                page_alice.locator(ivan_btn_sel).focus()
                page_alice.locator(ivan_btn_sel).click()
                page_alice.locator(ivan_row_sel).wait_for(state="hidden", timeout=6000)
                page_alice.locator('.toast--info:has-text("Requested resource was not found")').wait_for(
                    state="visible", timeout=5000
                )
                active_tag = page_alice.evaluate("() => document.activeElement?.tagName")
                assert active_tag in ("H2", "H3"), (
                    f"Focus must move cleanly to a section heading after 404 stale row removal (got {active_tag})"
                )

                # 12. TOCTOU 200 OK with stillPending === false -> full re-render branch runs with 0 page errors
                add_pending_member_via_ui(
                    page_alice,
                    email="julia@example.com",
                    name="Julia Claimed",
                    send_invite=False,
                )
                julia_row_sel = '#pending-members-list .person-row:has-text("Julia Claimed")'
                julia_btn_sel = f'{julia_row_sel} button[data-action="resend-pending-invite"]'
                julia_pending_id = page_alice.locator(julia_btn_sel).get_attribute("data-pending-id")
                assert julia_pending_id

                def simulate_toctou_claimed(route: Route) -> None:
                    resp = route.fetch()
                    data = resp.json()
                    if "group" in data and isinstance(data["group"].get("pending_members"), list):
                        data["group"]["pending_members"] = [
                            pm for pm in data["group"]["pending_members"] if str(pm.get("id")) != julia_pending_id
                        ]
                    route.fulfill(
                        status=resp.status,
                        content_type="application/json",
                        body=json.dumps(data),
                    )

                page_alice.route("**/pending-members/*/resend-invite", simulate_toctou_claimed, times=1)
                page_alice.locator(julia_btn_sel).click()
                page_alice.locator('.toast:has-text("Invitation resent to Julia Claimed.")').wait_for(
                    state="visible", timeout=5000
                )
                page_alice.locator(julia_row_sel).wait_for(state="hidden", timeout=5000)
                # Ensure no ReferenceError or page error occurred in the !stillPending branch
                assert not err_alice.page_errors, f"Page errors on !stillPending TOCTOU branch: {err_alice.page_errors}"

                # 13. 6-locale parity (en, es, ca, fr, de, ar RTL) + real translations + dir + Label-in-Name + 0px overflow
                # Reload Alice so persisted server state is clean before locale checks
                page_alice.reload(wait_until="networkidle")
                english_btn_label = ""
                for loc in LOCALES:
                    switch_locale(page_alice, loc)
                    doc_dir = page_alice.evaluate("() => document.documentElement.dir")
                    expected_dir = "rtl" if loc == "ar" else "ltr"
                    assert doc_dir == expected_dir, f"Locale {loc}: expected dir={expected_dir!r}, got {doc_dir!r}"

                    open_people_tab(page_alice)
                    pending_text = page_alice.locator("#pending-members-list").inner_text()
                    assert "admin.pending_" not in pending_text, f"Raw i18n key leaked in People ({loc})"
                    btn_label = page_alice.locator(dave_resend_sel).inner_text().strip()
                    if loc == "en":
                        english_btn_label = btn_label
                    else:
                        assert btn_label != english_btn_label, (
                            f"Locale {loc} resend button was not translated: {btn_label!r}"
                        )
                    if loc == "ar":
                        assert ARABIC_RE.search(btn_label), f"Arabic resend button lacks Arabic script: {btn_label!r}"
                        assert ARABIC_RE.search(pending_text), "Arabic pending list lacks Arabic script"

                    assert_label_in_name(page_alice, dave_resend_sel, f"People Resend ({loc})")
                    assert_no_horizontal_overflow(page_alice, f"People desktop ({loc})")

                    open_status_tab(page_alice)
                    status_panel_text = page_alice.locator("#panel-group-status").inner_text()
                    assert "admin.pending_" not in status_panel_text, f"Raw i18n key leaked in Status ({loc})"
                    if loc == "ar":
                        assert ARABIC_RE.search(page_alice.locator(eve_status_btn_sel).inner_text()), (
                            "Arabic Group Status resend button lacks Arabic script"
                        )
                    assert_label_in_name(page_alice, eve_status_btn_sel, f"Status Resend ({loc})")
                    assert_no_horizontal_overflow(page_alice, f"Status desktop ({loc})")

                # 14. Mobile 390x844 + High Contrast AAA + 130% text scale + enhanced reading spacing (DE & AR RTL)
                page_alice.set_viewport_size({"width": 390, "height": 844})
                page_alice.evaluate(
                    """() => {
                        document.documentElement.dataset.contrast = 'high';
                        document.documentElement.dataset.textScale = '130';
                        document.documentElement.dataset.readingSpacing = 'true';
                    }"""
                )
                for loc in ("de", "ar"):
                    switch_locale(page_alice, loc)
                    open_people_tab(page_alice)
                    assert_touch_target(page_alice, dave_resend_sel, f"Mobile People Resend ({loc})")
                    assert_no_horizontal_overflow(page_alice, f"Mobile People HC+130% ({loc})")
                    open_status_tab(page_alice)
                    assert_touch_target(page_alice, eve_status_btn_sel, f"Mobile Status Resend ({loc})")
                    assert_no_horizontal_overflow(page_alice, f"Mobile Status HC+130% ({loc})")

                def assert_no_unexpected_errors(
                    tracker: PageErrorTracker, expected_statuses: tuple[str, ...]
                ) -> None:
                    assert not tracker.page_errors, f"Page errors: {tracker.page_errors}"
                    assert not tracker.failed_assets, f"Failed assets: {tracker.failed_assets}"
                    unexpected = [
                        e
                        for e in tracker.console_errors
                        if not any(f"status of {code}" in e for code in expected_statuses)
                    ]
                    assert not unexpected, f"Unexpected console errors: {unexpected}"

                assert_no_unexpected_errors(err_alice, ("429", "502", "404"))
                assert_no_unexpected_errors(err_bob, ("403", "429"))
                ctx_alice.close()
                ctx_bob.close()
                browser.close()
        finally:
            server.stop()
            resend.stop()
            oauth.stop()
    print("  [PASS] Phase 1 (Configured Mail E2E + In-Flight + Restart + Demotion + 502/404/TOCTOU + 6 Locales + RTL + HC + Mobile)")


def run_disabled_mail_suite() -> None:
    print("\n=== Phase 2: Disabled Mail (`MAIL_PROVIDER=disabled`) E2E Suite ===")
    with tempfile.TemporaryDirectory(prefix="apfa_e2e_resend_disabled_") as tmp:
        data_dir = Path(tmp) / "data"
        oauth = MockGoogleOAuthServer().start()
        server = MailRustAppServer(
            data_dir=data_dir,
            oauth_auth_url=oauth.auth_url,
            oauth_token_url=oauth.token_url,
            oauth_userinfo_url=oauth.userinfo_url,
            extra_env={"MAIL_PROVIDER": "disabled"},
        ).start()

        try:
            with sync_playwright() as pw:
                browser = launch_chromium(pw)
                ctx = create_context(browser, viewport={"width": 1280, "height": 850})
                page = ctx.new_page()
                tracker = PageErrorTracker(page)

                sign_in_via_google_oauth(page, server.base_url, "alice", "Alice Rivera")
                dismiss_cookie_banner(page)
                create_group_via_ui(page, "Unconfigured Mail Circle")
                add_pending_member_via_ui(
                    page,
                    email="nomail@example.com",
                    name="NoMail Guest",
                    send_invite=False,
                )

                # Hint banner visible & button disabled with aria-describedby
                hint = page.locator("#pending-members-mail-hint")
                hint.wait_for(state="visible", timeout=5000)
                en_hint_text = hint.inner_text().strip()
                assert en_hint_text and "admin.pending_" not in en_hint_text

                btn = page.locator('#pending-members-list button[data-action="resend-pending-invite"]').first
                assert btn.is_disabled(), "Resend button must be disabled when mail is unconfigured"
                assert btn.get_attribute("aria-describedby") == "pending-members-mail-hint"

                # Group Status stays clean (omits disabled per-row button when mail is unconfigured)
                open_status_tab(page)
                page.locator('#panel-group-status .status-member-row--pending:has-text("NoMail Guest")').wait_for(
                    state="visible", timeout=5000
                )
                assert page.locator('#panel-group-status button[data-action="resend-pending-invite"]').count() == 0

                # Arabic RTL mobile 390px overflow + Arabic script check on disabled hint banner
                page.set_viewport_size({"width": 390, "height": 844})
                switch_locale(page, "ar")
                assert page.evaluate("() => document.documentElement.dir") == "rtl"
                open_people_tab(page)
                assert hint.is_visible()
                ar_hint_text = hint.inner_text().strip()
                assert "admin.pending_" not in ar_hint_text
                assert ARABIC_RE.search(ar_hint_text), f"Arabic mail hint lacks Arabic script: {ar_hint_text!r}"
                assert_no_horizontal_overflow(page, "Disabled mail hint Arabic RTL 390px")

                tracker.assert_clean()
                ctx.close()
                browser.close()
        finally:
            server.stop()
            oauth.stop()
    print("  [PASS] Phase 2 (Disabled Mail Hint + aria-describedby + Clean Group Status + Arabic RTL)")


def main() -> None:
    run_configured_mail_suite()
    run_disabled_mail_suite()
    print("\nALL ADMIN RESEND PENDING INVITATION E2E TESTS PASSED (0 FLAWS)!")


if __name__ == "__main__":
    main()
