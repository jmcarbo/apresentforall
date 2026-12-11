"""
Comprehensive Playwright E2E Test Suite for Third-Party Email Capabilities via Resend (PR #6).

Exercises the REAL compiled Rust server against:
  - Local Resend REST API Mock Server (`mock_resend_server.py`)
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (`mock_google_oauth.py`)
  - Local Boutique Product Store Server (`mock_store_server.py`)
  - Real plain-file JSON persistence (`data/mail_prefs/<user_id>.json`, `data/mail_logs/<user_id>.json`) + full server restart
  - Three independent user browser contexts (Alice Rivera = Organizer, Bob Chen = Member, Carol Patel = Member)

Verifies all 10 end-to-end scenarios:
  1. Resend Configured Server Boot + Status + Deploy-to-Fly Modal (Configured badge & optional Resend secrets)
  2. Sign-in (Alice) + Mail & Notifications Modal + Test Email Delivery (Bearer auth, Idempotency-Key, HTML/text, activity log)
  3. Circle Creation + Email Invite + Deep-Link `/?invite=` Auto-Fill + `MemberJoined` Auto-Email
  4. Wishlist Creation + Auto `WishAdded` Email + Non-Login Contact Quick-Pick Invite (Grandma Elena)
  5. Organizer Wishlist Reminder (`zero_wishes` scope & Non-Organizer 403 Guard)
  6. Bob Claims Alice's Wishes + Private Shopping List Email (`shopping_list_summary` strictly to Bob)
  7. Surprise Shield Buyer Alerts (`claimed_wish_edited`, `claim_released`, `claimed_wish_removed`) — ZERO Oracle & ZERO Leak
  8. Notification Preferences Opt-Out & Plain-File Persistence Across Hard Server Restart
  9. Safe Group Deletion Auto-Notice (`group_deleted`) with ZERO claim/buyer/purchase leaks
  10. Responsive (`1440x900` & `390x844`), Fitts's Law (`>= 44px`), WCAG Contrast + Disabled Mail Mode (`MAIL_PROVIDER=disabled`)

Run directly:
  python3 tests/e2e/test_third_party_mail.py
"""

from __future__ import annotations

import json
import math
import re
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    assert_no_horizontal_overflow,
    create_context,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_resend_server import MailRustAppServer, MockResendServer
from mock_store_server import MockStoreServer

CSRF_HEADERS = {"X-Requested-With": "fetch"}
EXPECTED_RESEND_KEY = "fake-e2e-resend-key"
EXPECTED_MAIL_FROM = "A Present For All <gifts@example.com>"
EXPECTED_REPLY_TO = "support@example.com"

FORBIDDEN_CLAIM_LEAK_WORDS = (
    "claimed",
    "buyer",
    "purchased",
    "who bought",
    "pour-over",
    "merino",
)

FORBIDDEN_WISHLIST_KEYS = (
    "claimed_by",
    "claimed_by_name",
    "claimed_at",
    "purchased",
    "is_claimed",
    "buyer",
)


# ---------------------------------------------------------------------------
# Helpers: Contrast, Fitts, Present Actions & JSON Scanning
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
        "contrast_ratio": ratio,
        "wcag_grade": grade,
        "wcag_pass": ratio >= aa,
        "font_size_px": round(fs, 1),
    }


def measure_height(page: Page, selector: str) -> float:
    box = page.locator(selector).bounding_box()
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


def fetch_and_add_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expected_price: str | None = None,
) -> str:
    page.fill("#input-present-url", product_url)
    page.click("#btn-fetch-url")
    page.wait_for_function(
        """(expected) => {
            const el = document.getElementById('input-present-name');
            return el && el.value.trim().includes(expected);
        }""",
        arg=expected_name,
        timeout=10000,
    )
    if expected_price is not None:
        assert page.input_value("#input-present-price").strip() == expected_price
    page.click("#btn-add-present")
    card = page.locator(f'#my-wishlist-grid .present-card:has-text("{expected_name}")')
    card.wait_for(state="visible", timeout=10000)
    pid = card.get_attribute("data-present-id")
    assert pid
    return pid


def fetch_and_submit_target_present(
    page: Page,
    product_url: str,
    expected_name: str,
    expected_price: str | None = None,
) -> None:
    page.wait_for_selector("#modal-add-target-present[open]", state="visible", timeout=10000)
    page.fill("#input-target-present-url", product_url)
    page.click("#btn-target-fetch-url")
    page.wait_for_function(
        """(expected) => {
            const el = document.getElementById('input-target-present-name');
            return el && el.value.trim() === expected;
        }""",
        arg=expected_name,
        timeout=10000,
    )
    if expected_price is not None:
        assert page.input_value("#input-target-present-price").strip() == expected_price
    page.click("#btn-submit-target-present")
    page.wait_for_selector("#modal-add-target-present[open]", state="hidden", timeout=10000)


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


def api_get_json(page: Page, path: str) -> tuple[int, dict[str, Any]]:
    resp = page.request.get(path)
    return resp.status, resp.json()


def api_post_json(page: Page, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    resp = page.request.post(
        path,
        headers={**CSRF_HEADERS, "Content-Type": "application/json"},
        data=json.dumps(payload),
    )
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text()}
    return resp.status, body


def assert_resend_envelope(msg: dict[str, Any], *, expected_to: str, expected_event: str) -> None:
    assert msg["authorization_verified"] is True, f"Auth not verified on {msg['id']}"
    assert msg["id"].startswith("re_mock_"), f"Unexpected Resend ID: {msg['id']}"
    assert msg["idempotency_key"], f"Missing Idempotency-Key on {msg['id']}"
    assert msg["from"] == EXPECTED_MAIL_FROM, f"Unexpected from: {msg['from']}"
    assert msg["reply_to"] == EXPECTED_REPLY_TO, f"Unexpected reply_to: {msg['reply_to']}"
    assert msg["to"] == [expected_to], f"Expected to=[{expected_to}], got {msg['to']}"
    assert msg["event"] == expected_event, f"Expected event={expected_event}, got {msg['event']}"
    assert "<html" in msg["html"].lower() or "<table" in msg["html"].lower(), f"Missing HTML body on {msg['id']}"
    assert len(msg["text"].strip()) >= 20, f"Plaintext body too short on {msg['id']}"


def run_third_party_mail_suite() -> dict[str, Any]:
    results: dict[str, Any] = {
        "suite": "PR #6 Third-Party Email Capabilities via Resend E2E",
        "tests": [],
        "passed": 0,
        "failed": 0,
        "metrics": {},
    }

    def record_pass(name: str, detail: str) -> None:
        results["tests"].append({"name": name, "status": "PASS", "detail": detail})
        results["passed"] += 1
        print(f"  [PASS] {name} — {detail}")

    with tempfile.TemporaryDirectory(prefix="apfa_mail_resend_e2e_") as tmp:
        data_dir = Path(tmp) / "data_configured"
        disabled_data_dir = Path(tmp) / "data_disabled"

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

        disabled_server: MailRustAppServer | None = None

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p, headless=True)

                # ==============================================================
                # 1. Resend Configured Server Boot + Status + Deploy-to-Fly Modal
                # ==============================================================
                ctx_alice = create_context(browser, {"width": 1440, "height": 900})
                page_alice = ctx_alice.new_page()
                err_alice = PageErrorTracker(page_alice, "alice-desktop")

                page_alice.goto(rust_server.base_url, wait_until="networkidle")
                page_alice.wait_for_selector("#btn-deploy-fly", state="visible", timeout=10000)

                fly_status_code, fly_info = api_get_json(page_alice, f"{rust_server.base_url}/api/deploy/fly-info")
                assert fly_status_code == 200
                assert fly_info["mail_configured"] is True, f"Expected mail_configured=True: {fly_info}"
                assert fly_info["mail_provider"] == "resend"
                assert "mail_from" not in fly_info, f"Unauthenticated fly-info must not leak mail_from: {fly_info}"
                opt_secret_names = {s["name"] for s in fly_info.get("optional_secrets", [])}
                for expected_secret in ("RESEND_API_KEY", "MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
                    assert expected_secret in opt_secret_names, f"Missing optional secret {expected_secret}"

                page_alice.click("#btn-deploy-fly")
                page_alice.wait_for_selector("#modal-deploy-fly[open]", state="visible", timeout=10000)
                fly_badge_text = page_alice.locator("#fly-mail-status-badge").inner_text().strip()
                assert "Configured" in fly_badge_text and "Resend" in fly_badge_text, (
                    f"Expected Configured · Resend badge, got: {fly_badge_text}"
                )
                opt_list_text = page_alice.locator("#fly-optional-secrets-list").inner_text()
                for secret_name in ("RESEND_API_KEY", "MAIL_FROM", "MAIL_REPLY_TO", "APP_PUBLIC_URL"):
                    assert secret_name in opt_list_text, f"Missing {secret_name} in Deploy modal"
                assert_no_horizontal_overflow(page_alice, "deploy-to-fly-modal")
                page_alice.click('#modal-deploy-fly [data-close-modal="modal-deploy-fly"]')
                page_alice.wait_for_selector("#modal-deploy-fly[open]", state="hidden", timeout=10000)
                err_alice.assert_clean()

                record_pass(
                    "1. Resend Configured Server Boot + Status + Deploy-to-Fly Modal",
                    f"Badge='{fly_badge_text}', optional secrets={sorted(opt_secret_names)}",
                )

                # ==============================================================
                # 2. Sign-in (Alice) + Mail & Notifications Modal + Test Email
                # ==============================================================
                sign_in_via_google_oauth(page_alice, rust_server.base_url, "alice", "Alice Rivera")
                page_alice.wait_for_selector("#mail-status-dot.mail-status-dot--on", state="attached", timeout=10000)

                _, alice_me = api_get_json(page_alice, f"{rust_server.base_url}/api/me")
                alice_user_id = alice_me.get("user", alice_me)["id"]

                page_alice.click("#btn-mail-settings")
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                pill_text = page_alice.locator("#mail-provider-pill").inner_text().strip()
                detail_text = page_alice.locator("#mail-provider-detail").inner_text().strip()
                assert "Resend Connected" in pill_text, f"Unexpected provider pill: {pill_text}"
                assert EXPECTED_MAIL_FROM in detail_text, f"Unexpected provider detail: {detail_text}"
                assert not page_alice.locator("#btn-send-test-email").is_disabled()

                page_alice.click("#btn-send-test-email")
                page_alice.wait_for_selector("#mail-test-result:not([hidden])", state="visible", timeout=10000)
                test_banner_text = page_alice.locator("#mail-test-result").inner_text().strip()
                assert "re_mock_" in test_banner_text, f"Expected re_mock_ ID in test banner: {test_banner_text}"

                test_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "test_email" and m["to"] == ["alice.rivera@example.com"],
                    description="Alice test_email",
                )
                assert_resend_envelope(test_msg, expected_to="alice.rivera@example.com", expected_event="test_email")
                assert test_msg["id"] in test_banner_text
                assert "Alice Rivera" in test_msg["html"]

                # Personal Email Activity lists the sent test email
                page_alice.locator('#mail-activity-list .mail-activity-item:has-text("Test Email")').wait_for(
                    state="visible", timeout=10000
                )
                activity_text = page_alice.locator("#mail-activity-list").inner_text()
                assert "alice.rivera@example.com" in activity_text
                assert test_msg["id"] in activity_text

                page_alice.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)

                record_pass(
                    "2. Alice Sign-in + Mail Settings Modal + Live Test Email",
                    f"Delivered {test_msg['id']} (Bearer verified, Idempotency-Key={test_msg['idempotency_key']})",
                )

                # ==============================================================
                # 3. Circle Creation + Email Invite + Deep-Link /?invite= + MemberJoined
                # ==============================================================
                winter_id, winter_invite = create_circle(
                    page_alice,
                    "Winter Holiday Circle",
                    "Warm family & friends holiday gift exchange",
                    first_circle=True,
                )

                page_alice.click("#btn-email-invite")
                page_alice.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
                assert page_alice.locator("#email-invite-code-pill").inner_text().strip() == winter_invite
                link_preview = page_alice.locator("#email-invite-link-preview").inner_text().strip()
                assert f"/?invite={winter_invite}" in link_preview, f"Unexpected link preview: {link_preview}"

                page_alice.fill("#input-invite-email", "bob.chen@example.com")
                page_alice.fill("#input-invite-recipient-name", "Bob Chen")
                page_alice.fill("#input-invite-note", "Can't wait to celebrate!")
                page_alice.click("#btn-submit-email-invite")
                page_alice.wait_for_selector("#modal-email-invite[open]", state="hidden", timeout=10000)

                invite_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and m["to"] == ["bob.chen@example.com"],
                    description="Bob circle_invite email",
                )
                assert_resend_envelope(invite_msg, expected_to="bob.chen@example.com", expected_event="circle_invite")
                assert winter_invite in invite_msg["html"] and winter_invite in invite_msg["text"]
                assert "Can&#39;t wait to celebrate!" in invite_msg["html"] or "Can't wait to celebrate!" in invite_msg["html"]
                assert "Can't wait to celebrate!" in invite_msg["text"]

                # Extract exact /?invite= deep-link from rendered email HTML
                deep_link_match = re.search(
                    r'href="(https?://[^"]+/\?invite=[A-Za-z0-9_-]+)"',
                    invite_msg["html"],
                )
                assert deep_link_match, f"Deep-link /?invite= not found in invite HTML:\n{invite_msg['html']}"
                bob_deep_link = deep_link_match.group(1)
                assert bob_deep_link.endswith(f"/?invite={winter_invite}"), f"Unexpected deep link: {bob_deep_link}"

                # Bob opens the exact /?invite= deep-link unauthenticated
                ctx_bob = create_context(browser, {"width": 1440, "height": 900})
                page_bob = ctx_bob.new_page()
                err_bob = PageErrorTracker(page_bob, "bob-desktop")

                page_bob.goto(bob_deep_link, wait_until="networkidle")
                page_bob.wait_for_selector("#auth-invite-banner:not([hidden])", state="visible", timeout=10000)
                banner_text = page_bob.locator("#auth-invite-banner-text").inner_text().strip()
                assert winter_invite in banner_text, f"Invite code missing from #auth-invite-banner: {banner_text}"

                # Bob signs in via Google OAuth2 directly from the landing page
                page_bob.click("#btn-google-signin")
                page_bob.wait_for_selector('[data-testid="oauth-user-bob"]', state="visible", timeout=10000)
                page_bob.click('[data-testid="oauth-user-bob"]')
                page_bob.wait_for_selector("#app-view", state="visible", timeout=10000)

                # Join modal must auto-open with invite code pre-populated!
                page_bob.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
                prefilled_code = page_bob.input_value("#input-invite-code").strip()
                assert prefilled_code == winter_invite, f"Expected prefilled '{winter_invite}', got '{prefilled_code}'"

                page_bob.click("#btn-submit-join")
                page_bob.wait_for_selector("#workspace-view", state="visible", timeout=10000)
                page_bob.wait_for_function(
                    """() => document.getElementById('active-group-name')?.textContent?.trim() === 'Winter Holiday Circle'""",
                    timeout=10000,
                )

                _, bob_me = api_get_json(page_bob, f"{rust_server.base_url}/api/me")
                bob_user_id = bob_me.get("user", bob_me)["id"]

                # Verify automatic MemberJoined email delivered to Alice (organizer)
                joined_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "member_joined"
                    and m["to"] == ["alice.rivera@example.com"]
                    and "Bob Chen" in m["text"],
                    description="Alice member_joined auto-email for Bob",
                )
                assert_resend_envelope(
                    joined_msg, expected_to="alice.rivera@example.com", expected_event="member_joined"
                )
                assert "Bob Chen" in joined_msg["html"]

                record_pass(
                    "3. Email Invite + /?invite= Deep-Link Auto-Fill + MemberJoined Auto-Email",
                    f"Invite={invite_msg['id']}, deep-link={bob_deep_link}, MemberJoined={joined_msg['id']}",
                )

                # ==============================================================
                # 4. Wishlist Creation + Auto WishAdded + Non-Login Quick-Pick Invite
                # ==============================================================
                kettle_id = fetch_and_add_present(
                    page_alice,
                    store_server.product_url("ceramic-pour-over"),
                    "Handcrafted Ceramic Pour-Over Coffee Set",
                    expected_price="68.00",
                )

                # Bob receives automatic WishAdded email; Alice does NOT
                wish_msg_bob = resend_server.wait_for_message(
                    lambda m: m["event"] == "wish_added"
                    and m["to"] == ["bob.chen@example.com"]
                    and "Handcrafted Ceramic Pour-Over Coffee Set" in m["text"],
                    description="Bob wish_added auto-email for Alice's kettle",
                )
                assert_resend_envelope(wish_msg_bob, expected_to="bob.chen@example.com", expected_event="wish_added")
                assert "68.00" in wish_msg_bob["html"] or "€68.00" in wish_msg_bob["text"]

                alice_wish_added = [
                    m
                    for m in resend_server.get_messages()
                    if m["event"] == "wish_added" and m["to"] == ["alice.rivera@example.com"]
                ]
                assert len(alice_wish_added) == 0, f"Alice must NOT receive wish_added for her own wish: {alice_wish_added}"

                # Add a second personal wish for Alice (Merino Throw €95.00) for later ClaimedWishRemoved test
                throw_id = fetch_and_add_present(
                    page_alice,
                    store_server.product_url("merino-throw-blanket"),
                    "Woven Merino Wool Throw Blanket",
                    expected_price="95.00",
                )

                # Create subgroup "The Rivera Family", assign Alice, add Leo Rivera (child) + Grandma Elena (email)
                page_alice.reload(wait_until="networkidle")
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

                # Assign Alice to The Rivera Family
                alice_sg_select = page_alice.locator(
                    '#people-list .person-row:has-text("Alice Rivera") select[data-action="assign-subgroup"]'
                )
                alice_sg_select.select_option(rivera_sg_id)
                page_alice.locator(
                    '#subgroups-grid .subgroup-card:has-text("The Rivera Family") .member-chip:has-text("Alice Rivera")'
                ).wait_for(state="visible", timeout=10000)

                # Non-login child Leo Rivera (in The Rivera Family)
                page_alice.click("#btn-add-managed-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
                page_alice.fill("#input-person-name", "Leo Rivera")
                page_alice.fill("#input-person-email", "")
                page_alice.fill("#input-person-notes", "Age 6 · loves wooden trains")
                page_alice.select_option("#select-person-subgroup", rivera_sg_id)
                page_alice.click("#btn-save-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
                leo_row = page_alice.locator('#people-list .person-row:has-text("Leo Rivera")')
                leo_row.wait_for(state="visible", timeout=10000)

                # Add Leo's wooden train (€42.50) and Rivera Family shared board game (€55.00)
                leo_row.locator('[data-action="add-for-target"]').click()
                fetch_and_submit_target_present(
                    page_alice,
                    store_server.product_url("wooden-train-set"),
                    "Nordic Beechwood Train Set",
                    expected_price="42.50",
                )

                rivera_card.locator('[data-action="add-for-target"]').click()
                fetch_and_submit_target_present(
                    page_alice,
                    store_server.product_url("board-game-bundle"),
                    "Fireside Family Board Game Trio",
                    expected_price="55.00",
                )

                # Add non-login contact with email: Grandma Elena (elena@example.com)
                page_alice.click("#btn-add-managed-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="visible", timeout=10000)
                page_alice.fill("#input-person-name", "Grandma Elena")
                page_alice.fill("#input-person-email", "elena@example.com")
                page_alice.fill("#input-person-notes", "Prefers email invites")
                page_alice.click("#btn-save-person")
                page_alice.wait_for_selector("#modal-managed-person[open]", state="hidden", timeout=10000)
                elena_row = page_alice.locator('#people-list .person-row:has-text("Grandma Elena")')
                elena_row.wait_for(state="visible", timeout=10000)

                # Click Email Invite directly on Grandma Elena's row -> pre-fills email & name!
                elena_row.locator('[data-action="email-invite-person"]').click()
                page_alice.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
                assert page_alice.input_value("#input-invite-email").strip() == "elena@example.com"
                assert page_alice.input_value("#input-invite-recipient-name").strip() == "Grandma Elena"
                assert page_alice.locator("#email-invite-quickpicks:not([hidden])").is_visible()
                page_alice.fill("#input-invite-note", "We saved a spot for you in our holiday circle!")
                page_alice.click("#btn-submit-email-invite")
                page_alice.wait_for_selector("#modal-email-invite[open]", state="hidden", timeout=10000)

                elena_invite_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "circle_invite" and m["to"] == ["elena@example.com"],
                    description="Grandma Elena quick-pick circle_invite",
                )
                assert_resend_envelope(
                    elena_invite_msg, expected_to="elena@example.com", expected_event="circle_invite"
                )
                assert "Grandma Elena" in elena_invite_msg["html"]

                record_pass(
                    "4. Auto WishAdded + Non-Login Contact Quick-Pick Invite",
                    f"Bob WishAdded={wish_msg_bob['id']}, Alice self-emails=0, Grandma Elena invite={elena_invite_msg['id']}",
                )

                # ==============================================================
                # 5. Organizer Wishlist Reminder (zero_wishes & Non-Organizer 403 Guard)
                # ==============================================================
                ctx_carol = create_context(browser, {"width": 1440, "height": 900})
                page_carol = ctx_carol.new_page()
                err_carol = PageErrorTracker(page_carol, "carol-desktop")

                sign_in_via_google_oauth(page_carol, rust_server.base_url, "carol", "Carol Patel")
                page_carol.click("#btn-empty-join-group")
                page_carol.wait_for_selector("#modal-join-group[open]", state="visible", timeout=10000)
                page_carol.fill("#input-invite-code", winter_invite)
                page_carol.click("#btn-submit-join")
                page_carol.wait_for_selector("#workspace-view", state="visible", timeout=10000)

                _, carol_me = api_get_json(page_carol, f"{rust_server.base_url}/api/me")
                carol_user_id = carol_me.get("user", carol_me)["id"]

                # Wait for Carol's MemberJoined email to Alice
                resend_server.wait_for_message(
                    lambda m: m["event"] == "member_joined" and "Carol Patel" in m["text"],
                    description="Alice member_joined auto-email for Carol",
                )

                # Bob adds a wish so Alice & Bob both have wishes while Carol has 0 wishes
                fetch_and_add_present(
                    page_bob,
                    store_server.product_url("mechanical-keyboard"),
                    "Walnut Mechanical Keyboard — Tactile",
                    expected_price="145.00",
                )

                # Verify Bob (non-organizer) does NOT see #btn-email-reminder AND API returns 403
                page_bob.reload(wait_until="networkidle")
                page_bob.click("#tab-people-families")
                page_bob.wait_for_selector("#panel-people-families", state="visible", timeout=10000)
                assert not page_bob.locator("#btn-email-reminder").is_visible(), (
                    "Non-organizer Bob must NOT see #btn-email-reminder"
                )

                bob_rem_status, bob_rem_body = api_post_json(
                    page_bob,
                    f"{rust_server.base_url}/api/groups/{winter_id}/mail/reminder",
                    {"scope": "zero_wishes", "note": "Unauthorized reminder attempt"},
                )
                assert bob_rem_status == 403, f"Expected 403 for non-organizer reminder, got {bob_rem_status}: {bob_rem_body}"

                # Alice (organizer) opens #btn-email-reminder, selects zero_wishes, sends reminder
                page_alice.reload(wait_until="networkidle")
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#btn-email-reminder", state="visible", timeout=10000)
                page_alice.click("#btn-email-reminder")
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
                page_alice.select_option("#select-reminder-scope", "zero_wishes")
                page_alice.fill("#input-reminder-note", "Please add 2–3 gift ideas before Sunday!")
                page_alice.click("#btn-submit-email-reminder")
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="hidden", timeout=10000)

                carol_reminder = resend_server.wait_for_message(
                    lambda m: m["event"] == "wishlist_reminder" and m["to"] == ["carol.patel@example.com"],
                    description="Carol zero_wishes wishlist_reminder",
                )
                assert_resend_envelope(
                    carol_reminder, expected_to="carol.patel@example.com", expected_event="wishlist_reminder"
                )
                assert "Please add 2–3 gift ideas before Sunday!" in carol_reminder["text"]

                all_reminders = [m for m in resend_server.get_messages() if m["event"] == "wishlist_reminder"]
                reminder_recipients = [m["to"][0] for m in all_reminders]
                assert reminder_recipients == ["carol.patel@example.com"], (
                    f"Only Carol (0 wishes) should receive reminder; got {reminder_recipients}"
                )
                rem_lower = (carol_reminder["subject"] + " " + carol_reminder["html"] + " " + carol_reminder["text"]).lower()
                for forbidden in FORBIDDEN_CLAIM_LEAK_WORDS:
                    assert forbidden not in rem_lower, f"Forbidden leak word '{forbidden}' found in wishlist_reminder"

                record_pass(
                    "5. Organizer Wishlist Reminder (zero_wishes & Non-Organizer 403 Guard)",
                    f"Bob DOM hidden + API 403; Carol reminder={carol_reminder['id']} (Alice/Bob excluded, 0 claim data)",
                )

                # ==============================================================
                # 6. Bob Claims Alice's Wishes + Private Shopping List Email
                # ==============================================================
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
                    card.locator('.status-badge:has-text("You\'re buying this")').wait_for(
                        state="visible", timeout=10000
                    )

                # Bob sets private budget (€200.00 total, €150.00 Rivera Family) & emails his shopping list
                page_bob.click("#tab-my-buying")
                page_bob.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
                page_bob.locator('.budget-empty [data-action="open-edit-budgets"]').click()
                page_bob.wait_for_selector("#modal-edit-budgets[open]", state="visible", timeout=10000)
                page_bob.fill("#input-total-budget", "200.00")
                page_bob.fill(f"#input-subgroup-budget-{rivera_sg_id}", "150.00")
                page_bob.click("#btn-save-budgets")
                page_bob.wait_for_selector("#modal-edit-budgets[open]", state="hidden", timeout=10000)
                page_bob.wait_for_selector("#btn-email-shopping-list", state="visible", timeout=10000)

                page_bob.click("#btn-email-shopping-list")
                shopping_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "shopping_list_summary" and m["to"] == ["bob.chen@example.com"],
                    description="Bob private shopping_list_summary",
                )
                assert_resend_envelope(
                    shopping_msg, expected_to="bob.chen@example.com", expected_event="shopping_list_summary"
                )
                assert "Handcrafted Ceramic Pour-Over Coffee Set" in shopping_msg["html"]
                assert "Nordic Beechwood Train Set" in shopping_msg["html"]
                assert "68.00" in shopping_msg["html"] and "42.50" in shopping_msg["html"]
                assert "200.00" in shopping_msg["html"]

                # Alice must NEVER receive shopping_list_summary
                alice_shopping = [
                    m
                    for m in resend_server.get_messages()
                    if m["event"] == "shopping_list_summary" and m["to"] == ["alice.rivera@example.com"]
                ]
                assert len(alice_shopping) == 0

                record_pass(
                    "6. Bob Claims Wishes + Private Shopping List & Budget Email",
                    f"ShoppingList={shopping_msg['id']} strictly to bob.chen@example.com (items + €200.00 budget)",
                )

                # ==============================================================
                # 7. Surprise Shield Buyer Alerts (Edited, Released, Removed) — ZERO Oracle & ZERO Leak
                # ==============================================================
                # 7a. Alice edits her claimed Ceramic Pour-Over Coffee Set (price 68.00 -> 72.00)
                page_alice.click("#tab-my-wishlist")
                page_alice.wait_for_selector("#panel-my-wishlist", state="visible", timeout=10000)

                # Verify Alice's GET /my-wishlist JSON still has ZERO claim/buyer fields!
                wl_status, wl_json = api_get_json(
                    page_alice, f"{rust_server.base_url}/api/groups/{winter_id}/my-wishlist"
                )
                assert wl_status == 200
                leaked_keys = scan_json_for_keys(wl_json, FORBIDDEN_WISHLIST_KEYS)
                assert not leaked_keys, f"Surprise Shield VIOLATION in Alice's my-wishlist: {leaked_keys}"

                kettle_card = page_alice.locator(f'#my-wishlist-grid .present-card[data-present-id="{kettle_id}"]')
                kettle_card.locator('[data-action="edit-present"]').click()
                page_alice.wait_for_selector("#modal-edit-present[open]", state="visible", timeout=10000)
                page_alice.fill("#input-edit-price", "72.00")
                page_alice.fill(
                    "#edit-present-description",
                    "Matte cream ceramic pour-over kettle with walnut handle — gift receipt appreciated!",
                )
                page_alice.click("#btn-save-present")
                page_alice.wait_for_selector("#modal-edit-present[open]", state="hidden", timeout=10000)

                edited_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "claimed_wish_edited" and m["to"] == ["bob.chen@example.com"],
                    description="Bob claimed_wish_edited alert",
                )
                assert_resend_envelope(
                    edited_msg, expected_to="bob.chen@example.com", expected_event="claimed_wish_edited"
                )
                assert "72.00" in edited_msg["html"] or "72.00" in edited_msg["text"]

                # 7b. Bob unclaims Rivera Family's shared Board Game Trio (Alice is in The Rivera Family subgroup!)
                page_bob.locator(
                    '#my-buying-list .buying-item:has-text("Fireside Family Board Game Trio") [data-action="unclaim"]'
                ).click()
                page_bob.locator('#my-buying-list .buying-item:has-text("Fireside Family Board Game Trio")').wait_for(
                    state="detached", timeout=10000
                )

                released_msg_carol = resend_server.wait_for_message(
                    lambda m: m["event"] == "claim_released" and m["to"] == ["carol.patel@example.com"],
                    description="Carol claim_released alert for Rivera Family shared wish",
                )
                assert_resend_envelope(
                    released_msg_carol, expected_to="carol.patel@example.com", expected_event="claim_released"
                )
                assert "Fireside Family Board Game Trio" in released_msg_carol["html"]

                # 7c. Alice deletes her claimed Woven Merino Wool Throw Blanket
                throw_card = page_alice.locator(f'#my-wishlist-grid .present-card[data-present-id="{throw_id}"]')
                throw_card.locator('[data-action="delete-present"]').click()
                page_alice.wait_for_selector("#modal-confirm-delete[open]", state="visible", timeout=10000)
                page_alice.click("#btn-confirm-delete")
                page_alice.wait_for_selector("#modal-confirm-delete[open]", state="hidden", timeout=10000)

                removed_msg = resend_server.wait_for_message(
                    lambda m: m["event"] == "claimed_wish_removed" and m["to"] == ["bob.chen@example.com"],
                    description="Bob claimed_wish_removed alert",
                )
                assert_resend_envelope(
                    removed_msg, expected_to="bob.chen@example.com", expected_event="claimed_wish_removed"
                )
                assert "Woven Merino Wool Throw Blanket" in removed_msg["html"]

                # STRICT SURPRISE SHIELD PROOF: Alice received ZERO secret buyer/claim emails AND ZERO leaked activity!
                secret_events = {"claimed_wish_edited", "claimed_wish_removed", "claim_released", "shopping_list_summary"}
                alice_secret_emails = [
                    m
                    for m in resend_server.get_messages()
                    if m["to"] == ["alice.rivera@example.com"] and m["event"] in secret_events
                ]
                assert len(alice_secret_emails) == 0, (
                    f"SURPRISE SHIELD LEAK! Alice received secret emails: {alice_secret_emails}"
                )

                act_status_a, act_json_a = api_get_json(page_alice, f"{rust_server.base_url}/api/mail/activity?limit=50")
                assert act_status_a == 200
                alice_leaked_logs = [
                    rec for rec in act_json_a["activity"] if rec["event_kind"] in secret_events
                ]
                assert len(alice_leaked_logs) == 0, (
                    f"SURPRISE SHIELD LEAK in Alice's /api/mail/activity: {alice_leaked_logs}"
                )

                act_status_b, act_json_b = api_get_json(page_bob, f"{rust_server.base_url}/api/mail/activity?limit=50")
                assert act_status_b == 200
                bob_event_kinds = {rec["event_kind"] for rec in act_json_b["activity"]}
                assert {"shopping_list_summary", "claimed_wish_edited", "claimed_wish_removed"}.issubset(
                    bob_event_kinds
                ), f"Expected Bob's private buyer alerts in activity, got {bob_event_kinds}"

                record_pass(
                    "7. Surprise Shield Buyer Alerts (Edited, Released, Removed — ZERO Leak)",
                    f"Bob got Edited={edited_msg['id']} & Removed={removed_msg['id']}; Carol got Released={released_msg_carol['id']}; Alice secret emails=0, leaked logs=0",
                )

                # ==============================================================
                # 8. Notification Preferences Opt-Out & Plain-File Persistence Across Restart
                # ==============================================================
                page_bob.click("#btn-mail-settings")
                page_bob.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                assert page_bob.locator("#pref-notify-wishlist").is_checked()
                page_bob.uncheck("#pref-notify-wishlist")
                page_bob.click("#btn-save-mail-prefs")
                page_bob.wait_for_timeout(350)
                page_bob.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
                page_bob.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)

                # Inspect plain files on disk!
                bob_prefs_file = data_dir / "mail_prefs" / f"{bob_user_id}.json"
                assert bob_prefs_file.is_file(), f"Missing plain-file mail prefs on disk: {bob_prefs_file}"
                disk_prefs = json.loads(bob_prefs_file.read_text(encoding="utf-8"))
                assert disk_prefs["notify_wishlist_updates"] is False
                assert disk_prefs["all_emails_enabled"] is True

                for uid in (alice_user_id, bob_user_id, carol_user_id):
                    log_file = data_dir / "mail_logs" / f"{uid}.json"
                    assert log_file.is_file(), f"Missing plain-file mail activity log on disk: {log_file}"
                    disk_logs = json.loads(log_file.read_text(encoding="utf-8"))
                    assert isinstance(disk_logs, list) and len(disk_logs) >= 1

                # Hard-restart Rust server against identical DATA_DIR
                rust_server.restart()

                page_bob.reload(wait_until="networkidle")
                page_bob.click("#btn-mail-settings")
                page_bob.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                assert not page_bob.locator("#pref-notify-wishlist").is_checked(), (
                    "Bob's notify_wishlist_updates=false did not persist across restart!"
                )
                assert page_bob.locator("#pref-all-emails-enabled").is_checked()
                assert page_bob.locator("#mail-activity-list .mail-activity-item").count() >= 3
                page_bob.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
                page_bob.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)

                # Alice adds a new wish -> Carol receives WishAdded, Bob (opted out) does NOT!
                page_alice.reload(wait_until="networkidle")
                fetch_and_add_present(
                    page_alice,
                    store_server.product_url("botanical-print-book"),
                    "Field Guide to Pressed Botanicals",
                )
                carol_botanical = resend_server.wait_for_message(
                    lambda m: m["event"] == "wish_added"
                    and m["to"] == ["carol.patel@example.com"]
                    and "Field Guide to Pressed Botanicals" in m["text"],
                    description="Carol wish_added for botanical book (post-restart)",
                )
                assert_resend_envelope(
                    carol_botanical, expected_to="carol.patel@example.com", expected_event="wish_added"
                )
                bob_botanical = [
                    m
                    for m in resend_server.get_messages()
                    if m["event"] == "wish_added"
                    and m["to"] == ["bob.chen@example.com"]
                    and "Field Guide to Pressed Botanicals" in m["text"]
                ]
                assert len(bob_botanical) == 0, f"Opted-out Bob still received wish_added: {bob_botanical}"

                record_pass(
                    "8. Notification Preferences Opt-Out & Plain-File Persistence Across Restart",
                    f"Verified {bob_prefs_file.name} + 3 mail_logs JSON files persisted across restart; Bob suppressed wish_added while Carol received {carol_botanical['id']}",
                )

                # ==============================================================
                # 10a. Responsive (1440x900 & 390x844) + Fitts (>= 44px) + WCAG Contrast (while workspace is active!)
                # ==============================================================
                fitts_measurements: dict[str, float] = {}
                wcag_measurements: list[dict[str, Any]] = []
                overflow_checks: list[dict[str, Any]] = []

                # Desktop 1440x900 checks
                assert_no_horizontal_overflow(page_alice, "desktop-1440-workspace")
                overflow_checks.append({"view": "desktop-1440-workspace", "overflow_px": 0})
                fitts_measurements["header_mail_btn"] = measure_height(page_alice, "#btn-mail-settings")
                fitts_measurements["circle_email_invite_btn"] = measure_height(page_alice, "#btn-email-invite")

                # Open Mail Settings modal -> measure Fitts & WCAG
                page_alice.click("#btn-mail-settings")
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "desktop-1440-mail-settings")
                overflow_checks.append({"view": "desktop-1440-mail-settings", "overflow_px": 0})
                fitts_measurements["send_test_email_btn"] = measure_height(page_alice, "#btn-send-test-email")
                fitts_measurements["save_mail_prefs_btn"] = measure_height(page_alice, "#btn-save-mail-prefs")
                wcag_measurements.append(measure_contrast(page_alice, "#mail-provider-pill", "Resend Connected Pill"))
                wcag_measurements.append(measure_contrast(page_alice, "#mail-provider-detail", "Mail Provider Detail"))
                wcag_measurements.append(measure_contrast(page_alice, "#btn-save-mail-prefs", "Save Preferences CTA"))
                wcag_measurements.append(measure_contrast(page_alice, "#modal-mail-settings .delete-group-shield-note__text", "Mail Surprise Shield Note"))
                page_alice.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)

                # Open Email Invite modal -> measure Fitts & WCAG
                page_alice.click("#btn-email-invite")
                page_alice.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "desktop-1440-email-invite")
                overflow_checks.append({"view": "desktop-1440-email-invite", "overflow_px": 0})
                fitts_measurements["submit_email_invite_btn"] = measure_height(page_alice, "#btn-submit-email-invite")
                wcag_measurements.append(measure_contrast(page_alice, "#btn-submit-email-invite", "Send Invite Email CTA"))
                page_alice.click('#modal-email-invite [data-close-modal="modal-email-invite"]')
                page_alice.wait_for_selector("#modal-email-invite[open]", state="hidden", timeout=10000)

                # Open Organizer Reminder modal -> measure Fitts & WCAG
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#btn-email-reminder", state="visible", timeout=10000)
                fitts_measurements["open_email_reminder_btn"] = measure_height(page_alice, "#btn-email-reminder")
                page_alice.click("#btn-email-reminder")
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "desktop-1440-email-reminder")
                overflow_checks.append({"view": "desktop-1440-email-reminder", "overflow_px": 0})
                fitts_measurements["submit_email_reminder_btn"] = measure_height(page_alice, "#btn-submit-email-reminder")
                wcag_measurements.append(measure_contrast(page_alice, "#btn-submit-email-reminder", "Send Reminder CTA"))
                page_alice.click('#modal-email-reminder [data-close-modal="modal-email-reminder"]')
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="hidden", timeout=10000)

                # Shopping & Budgets email button (Bob)
                page_bob.click("#tab-my-buying")
                page_bob.wait_for_selector("#btn-email-shopping-list", state="visible", timeout=10000)
                fitts_measurements["email_shopping_list_btn"] = measure_height(page_bob, "#btn-email-shopping-list")
                wcag_measurements.append(measure_contrast(page_bob, "#btn-email-shopping-list", "Email Shopping List Button"))

                # Mobile 390x844 checks across header & all mail modals + Shopping & Budgets
                page_alice.set_viewport_size({"width": 390, "height": 844})
                page_alice.wait_for_timeout(150)
                assert_no_horizontal_overflow(page_alice, "mobile-390-workspace")
                overflow_checks.append({"view": "mobile-390-workspace", "overflow_px": 0})
                fitts_measurements["mobile_header_mail_btn"] = measure_height(page_alice, "#btn-mail-settings")

                page_alice.click("#btn-mail-settings")
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-mail-settings")
                overflow_checks.append({"view": "mobile-390-mail-settings", "overflow_px": 0})
                page_alice.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')
                page_alice.wait_for_selector("#modal-mail-settings[open]", state="hidden", timeout=10000)

                page_alice.click("#btn-email-invite")
                page_alice.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-email-invite")
                overflow_checks.append({"view": "mobile-390-email-invite", "overflow_px": 0})
                page_alice.click('#modal-email-invite [data-close-modal="modal-email-invite"]')
                page_alice.wait_for_selector("#modal-email-invite[open]", state="hidden", timeout=10000)

                page_alice.click("#btn-email-reminder")
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-email-reminder")
                overflow_checks.append({"view": "mobile-390-email-reminder", "overflow_px": 0})
                page_alice.click('#modal-email-reminder [data-close-modal="modal-email-reminder"]')
                page_alice.wait_for_selector("#modal-email-reminder[open]", state="hidden", timeout=10000)

                page_alice.click("#tab-my-buying")
                page_alice.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
                assert_no_horizontal_overflow(page_alice, "mobile-390-shopping-budgets")
                overflow_checks.append({"view": "mobile-390-shopping-budgets", "overflow_px": 0})

                # Restore desktop viewport for Alice
                page_alice.set_viewport_size({"width": 1440, "height": 900})
                page_alice.wait_for_timeout(150)

                for k, h_px in fitts_measurements.items():
                    assert h_px >= 44.0, f"Fitts's Law violation: {k} height={h_px}px (< 44px)"
                for w_item in wcag_measurements:
                    assert w_item["wcag_pass"], f"WCAG contrast failure: {w_item}"

                # ==============================================================
                # 9. Safe Group Deletion Auto-Notice (GroupDeleted)
                # ==============================================================
                page_alice.click("#tab-people-families")
                page_alice.wait_for_selector("#btn-open-delete-group", state="visible", timeout=10000)
                page_alice.click("#btn-open-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="visible", timeout=10000)
                page_alice.fill("#input-delete-group-confirm", "Winter Holiday Circle")
                page_alice.check("#input-delete-group-ack")
                page_alice.click("#btn-confirm-delete-group")
                page_alice.wait_for_selector("#modal-delete-group[open]", state="hidden", timeout=10000)
                page_alice.wait_for_selector("#empty-groups-view", state="visible", timeout=10000)

                # Both Bob & Carol receive GroupDeleted email; Alice (actor) does NOT!
                del_msg_bob = resend_server.wait_for_message(
                    lambda m: m["event"] == "group_deleted" and m["to"] == ["bob.chen@example.com"],
                    description="Bob group_deleted auto-notice",
                )
                del_msg_carol = resend_server.wait_for_message(
                    lambda m: m["event"] == "group_deleted" and m["to"] == ["carol.patel@example.com"],
                    description="Carol group_deleted auto-notice",
                )
                for del_msg, recipient in (
                    (del_msg_bob, "bob.chen@example.com"),
                    (del_msg_carol, "carol.patel@example.com"),
                ):
                    assert_resend_envelope(del_msg, expected_to=recipient, expected_event="group_deleted")
                    combined = (del_msg["subject"] + " " + del_msg["html"] + " " + del_msg["text"]).lower()
                    for word in FORBIDDEN_CLAIM_LEAK_WORDS:
                        assert word not in combined, f"Leak word '{word}' in group_deleted email to {recipient}"

                alice_del_msgs = [
                    m
                    for m in resend_server.get_messages()
                    if m["event"] == "group_deleted" and m["to"] == ["alice.rivera@example.com"]
                ]
                assert len(alice_del_msgs) == 0, f"Actor Alice must not receive group_deleted: {alice_del_msgs}"

                err_alice.assert_clean()
                err_bob.assert_clean()
                err_carol.assert_clean()
                ctx_alice.close()
                ctx_bob.close()
                ctx_carol.close()

                record_pass(
                    "9. Safe Group Deletion Auto-Notice (GroupDeleted)",
                    f"Bob={del_msg_bob['id']}, Carol={del_msg_carol['id']} (Alice excluded, 0 claim/buyer leaks)",
                )

                # ==============================================================
                # 10b. Disabled Mail Mode (MAIL_PROVIDER=disabled) Verification
                # ==============================================================
                disabled_server = MailRustAppServer(
                    data_dir=disabled_data_dir,
                    oauth_auth_url=oauth_server.auth_url,
                    oauth_token_url=oauth_server.token_url,
                    oauth_userinfo_url=oauth_server.userinfo_url,
                    extra_env={"MAIL_PROVIDER": "disabled"},
                ).start()

                ctx_dis = create_context(browser, {"width": 1440, "height": 900})
                page_dis = ctx_dis.new_page()
                err_dis = PageErrorTracker(page_dis, "disabled-mode")

                page_dis.goto(disabled_server.base_url, wait_until="networkidle")
                page_dis.click("#btn-deploy-fly")
                page_dis.wait_for_selector("#modal-deploy-fly[open]", state="visible", timeout=10000)
                dis_fly_badge = page_dis.locator("#fly-mail-status-badge").inner_text().strip()
                assert "Not configured" in dis_fly_badge, f"Expected Not configured badge: {dis_fly_badge}"
                page_dis.click('#modal-deploy-fly [data-close-modal="modal-deploy-fly"]')

                sign_in_via_google_oauth(page_dis, disabled_server.base_url, "alice", "Alice Rivera")
                page_dis.wait_for_selector("#mail-status-dot.mail-status-dot--off", state="attached", timeout=10000)
                create_circle(page_dis, "Quiet Circle", "No email provider configured", first_circle=True)

                # Mail Settings modal shows calm Email Not Configured state + disabled test button
                page_dis.click("#btn-mail-settings")
                page_dis.wait_for_selector("#modal-mail-settings[open]", state="visible", timeout=10000)
                assert "Not Configured" in page_dis.locator("#mail-provider-pill").inner_text()
                assert page_dis.locator("#btn-send-test-email").is_disabled()
                page_dis.click('#modal-mail-settings [data-close-modal="modal-mail-settings"]')

                # Invite modal shows calm warning banner + disabled submit
                page_dis.click("#btn-email-invite")
                page_dis.wait_for_selector("#modal-email-invite[open]", state="visible", timeout=10000)
                assert page_dis.locator("#email-invite-disabled-banner").is_visible()
                assert page_dis.locator("#btn-submit-email-invite").is_disabled()
                page_dis.click('#modal-email-invite [data-close-modal="modal-email-invite"]')

                # Reminder modal shows calm warning banner + disabled submit
                page_dis.click("#tab-people-families")
                page_dis.click("#btn-email-reminder")
                page_dis.wait_for_selector("#modal-email-reminder[open]", state="visible", timeout=10000)
                assert page_dis.locator("#email-reminder-disabled-banner").is_visible()
                assert page_dis.locator("#btn-submit-email-reminder").is_disabled()
                page_dis.click('#modal-email-reminder [data-close-modal="modal-email-reminder"]')

                # Shopping & Budgets button disabled + inline hint visible
                page_dis.click("#tab-my-buying")
                page_dis.wait_for_selector("#panel-my-buying", state="visible", timeout=10000)
                assert page_dis.locator("#btn-email-shopping-list").is_disabled()
                assert page_dis.locator("#shopping-list-mail-hint").is_visible()

                err_dis.assert_clean()
                ctx_dis.close()
                browser.close()

                results["metrics"] = {
                    "total_resend_deliveries": len(resend_server.get_messages()),
                    "resend_auth_failures": len(resend_server.state.snapshot_auth_failures()),
                    "event_counts": {
                        ev: sum(1 for m in resend_server.get_messages() if m["event"] == ev)
                        for ev in sorted({m["event"] for m in resend_server.get_messages()})
                    },
                    "fitts_heights_px": fitts_measurements,
                    "wcag_contrast": wcag_measurements,
                    "overflow_checks": overflow_checks,
                }

                min_fitts = min(fitts_measurements.values())
                min_contrast = min(c["contrast_ratio"] for c in wcag_measurements)
                record_pass(
                    "10. Disabled Mail Mode + Responsive (1440 & 390) + Fitts (>=44px) + WCAG Contrast",
                    f"Disabled mode clean; 0px overflow across {len(overflow_checks)} views; min Fitts={min_fitts}px; min WCAG={min_contrast}:1; 0 console/page errors",
                )

        except Exception as exc:
            results["failed"] += 1
            results["error"] = f"{type(exc).__name__}: {exc}"
            results["traceback"] = traceback.format_exc()
            print(f"  [FAIL] {results['error']}")
            print(results["traceback"])
            raise
        finally:
            if disabled_server is not None:
                disabled_server.stop()
            rust_server.stop()
            resend_server.stop()
            store_server.stop()
            oauth_server.stop()

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = PROOFS_DIR / "third_party_mail_e2e_report.json"
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved E2E report to {report_path}")
    return results


if __name__ == "__main__":
    print("=== Running PR #6 Third-Party Email Capabilities (Resend) E2E Suite ===")
    report = run_third_party_mail_suite()
    print(f"=== PASSED: {report['passed']} / {report['passed'] + report['failed']} ===")
