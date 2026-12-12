#!/usr/bin/env python3
"""Exercise automatic mail grouping in Chromium. Pass --proofs to refresh the screenshots."""

from __future__ import annotations

import secrets
import signal
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from mock_resend_server import MailRustAppServer, MockResendServer
from test_edit_wish_target import (
    LOCALES, api_fetch_json, assert_touch_target, create_group_via_ui, join_group_via_ui, switch_locale,
)
from test_third_party_mail import EXPECTED_MAIL_FROM, EXPECTED_REPLY_TO, assert_resend_envelope

BOB = "bob.chen@example.com"
CAROL = "carol.patel@example.com"


def open_preferences(page: Page, expected: str) -> None:
    page.click("#btn-mail-settings")
    expect(page.locator("#form-mail-preferences:not([inert])")).to_be_visible()
    expect(page.locator(f"#pref-grouping-{expected}")).to_be_checked()


def choose_grouping(page: Page, current: str, new: str) -> None:
    open_preferences(page, current)
    page.check(f"#pref-grouping-{new}")
    with page.expect_response("**/api/mail/preferences") as saved:
        page.click("#btn-save-mail-prefs")
    assert saved.value.ok and saved.value.json()["preferences"]["grouping"] == new
    page.keyboard.press("Escape")


def check_settings(page: Page) -> None:
    labels = set()
    for locale in LOCALES:
        if locale != "en":
            page.set_viewport_size({"width": 390, "height": 844})
        switch_locale(page, locale)
        open_preferences(page, "smart")
        grouping = page.locator("#pref-grouping")
        labels.add(grouping.locator("legend").inner_text())
        assert "mail.grouping" not in grouping.inner_text()
        expect(grouping.get_by_role("radio")).to_have_count(3)
        for option in ("smart", "all", "immediate"):
            assert_touch_target(page, f'label[for="pref-grouping-{option}"]', option)
        assert_no_horizontal_overflow(page, locale)
        assert grouping.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        if locale == "ar":
            expect(page.locator("html")).to_have_attribute("dir", "rtl")
        if "--proofs" in sys.argv and locale in ("en", "ar"):
            page.mouse.move(0, 0)
            page.evaluate("document.fonts.ready")
            grouping.evaluate("el => el.scrollIntoView({block:'center', behavior:'instant'})")
            box = grouping.bounding_box()
            assert box
            page.screenshot(
                path=PROOFS_DIR / f"mail_grouping_{locale}.png", animations="disabled",
                clip={"x": box["x"] - 10, "y": box["y"] - 10,
                      "width": box["width"] + 20, "height": box["height"] + 20},
            )
        page.uncheck("#pref-all-emails-enabled")
        expect(grouping.get_by_role("radio", disabled=True)).to_have_count(3)
        page.check("#pref-all-emails-enabled")
        expect(grouping.get_by_role("radio", disabled=False)).to_have_count(3)
        page.keyboard.press("Escape")
    assert len(labels) == len(LOCALES)


def crash_before_delivery(server: MailRustAppServer, resend: MockResendServer) -> set[str]:
    # One join window for Alice and one wish window for Bob. Only Carol's
    # immediate notification may have been sent when the process dies.
    first = resend.wait_for_message(lambda m: m["event"] == "wish_added" and m["to"] == [CAROL])
    outbox = server.data_dir / "mail_outbox"
    pending = {path: path.read_bytes() for path in outbox.glob("*.json")}
    assert len(pending) == 2
    assert all(record.startswith(b"APFAPQ01") for record in pending.values())
    assert resend.get_messages() == [first]

    assert server.proc is not None
    server.proc.kill()
    exit_code = server.proc.wait(timeout=5)
    assert exit_code == -signal.SIGKILL
    server.restart()
    # Startup must retain the unexpired windows without dispatching them.
    assert {path: path.read_bytes() for path in outbox.glob("*.json")} == pending
    assert resend.get_messages() == [first]
    return {path.stem for path in pending}


def exercise(alice: Page, bob: Page, carol: Page, server: MailRustAppServer, resend: MockResendServer) -> None:
    circle = "Winter gift exchange"
    group_id, code = create_group_via_ui(alice, circle)
    join_group_via_ui(bob, code)
    join_group_via_ui(carol, code)
    check_settings(bob)
    choose_grouping(carol, "smart", "immediate")

    # The same burst goes to two people with different delivery preferences.
    gifts = ("Walnut keyboard", "Merino blanket", "Ceramic coffee set")
    paths = []
    pending_ids = set()
    for index, name in enumerate(gifts):
        status, result = api_fetch_json(alice, "POST", f"/api/groups/{group_id}/presents", {
            "url": f"https://shop.example/gift-{index}", "name": name, "description": "Forest green",
        })
        assert status == 201, result
        paths.append(f"/api/groups/{group_id}/presents/{result['present']['id']}")
        if index == 0:
            pending_ids = crash_before_delivery(server, resend)
    immediate = resend.wait_for_messages(
        lambda m: m["event"] == "wish_added" and m["to"] == [CAROL], min_count=3,
    )
    assert all(any(name in m["text"] for m in immediate) for name in gifts)
    # SIGTERM drains pending groups before shutdown without waiting five minutes.
    assert resend.get_messages() == immediate
    server.restart()
    assert not list((server.data_dir / "mail_outbox").glob("*.json"))
    joins = resend.wait_for_message(lambda m: m["event"] == "member_joined")
    assert_resend_envelope(joins, expected_to="alice.rivera@example.com", expected_event="member_joined")
    assert "2 new members" in joins["subject"]
    grouped = resend.wait_for_message(lambda m: m["event"] == "wish_added" and m["to"] == [BOB])
    assert_resend_envelope(grouped, expected_to=BOB, expected_event="wish_added")
    assert {
        m["idempotency_key"].removeprefix(m["event"] + "-") for m in (joins, grouped)
    } == pending_ids
    assert grouped["group_id"] == group_id
    for part in ("subject", "html", "text"):
        assert "3 new wishes" in grouped[part] and circle in grouped[part]
        assert all(secret not in grouped[part] for secret in (*gifts, "shop.example", "Alice Rivera", CAROL))
    preview = bob.context.new_page()
    preview.set_viewport_size({"width": 680, "height": 420})
    preview.goto(resend.render_url(grouped["id"]))
    expect(preview.get_by_role("heading")).to_contain_text("3 new wishes")
    if "--proofs" in sys.argv:
        preview.screenshot(path=PROOFS_DIR / "mail_grouping_email.png", full_page=True)
    preview.set_viewport_size({"width": 390, "height": 844})
    assert_no_horizontal_overflow(preview, "grouped email")
    preview.close()
    open_preferences(bob, "smart")
    expect(bob.locator("#mail-activity-list .mail-activity-item")).to_have_count(1)
    expect(bob.locator("#mail-activity-list")).to_contain_text(grouped["subject"])

    # Check that the broader option persists and groups buyer-only alerts as well.
    choose_grouping(carol, "immediate", "all")
    server.restart()
    carol.reload()
    open_preferences(carol, "all")
    carol.keyboard.press("Escape")
    for path in paths[:2]:
        status, _ = api_fetch_json(carol, "POST", f"{path}/claim")
        assert status == 200
        status, _ = api_fetch_json(alice, "PUT", path, {
            "url": "https://shop.example/edited", "name": "Changed wish", "description": "New size",
        })
        assert status == 200
    server.restart()
    edits = resend.wait_for_message(lambda m: m["event"] == "claimed_wish_edited")
    assert_resend_envelope(edits, expected_to=CAROL, expected_event="claimed_wish_edited")
    assert "2 edits" in edits["subject"]
    for path in paths[:2]:
        status, _ = api_fetch_json(carol, "DELETE", f"{path}/claim")
        assert status == 200
    server.restart()
    released = resend.wait_for_message(lambda m: m["event"] == "claim_released")
    assert_resend_envelope(released, expected_to=BOB, expected_event="claim_released")
    assert "2 claims released" in released["subject"]
    messages = resend.get_messages()
    assert len(messages) == len({m["idempotency_key"] for m in messages}) == 7
    status, records = api_fetch_json(alice, "GET", "/api/mail/activity")
    assert status == 200 and [r["event_kind"] for r in records["activity"]] == ["member_joined"]


def run() -> None:
    with tempfile.TemporaryDirectory(prefix="apfa_mail_grouping_") as tmp, sync_playwright() as pw:
        browser = launch_chromium(pw)
        oauth = MockGoogleOAuthServer().start()
        resend = MockResendServer().start()
        server = MailRustAppServer(
            Path(tmp), oauth.auth_url, oauth.token_url, oauth.userinfo_url,
            extra_env={
                "PQ_ENCRYPTION_MODE": "pq-hybrid-strict",
                "PQ_MASTER_KEY": secrets.token_urlsafe(32),
                "MAIL_PROVIDER": "resend",
                "MAIL_FROM": EXPECTED_MAIL_FROM,
                "MAIL_REPLY_TO": EXPECTED_REPLY_TO,
                "MAIL_ALLOW_LOCAL_ENDPOINT": "true",
                "RESEND_API_KEY": resend.expected_api_key,
                "RESEND_API_BASE_URL": resend.base_url,
            },
        )
        try:
            server.start()
            pages = [create_context(browser).new_page() for _ in range(3)]
            trackers = []
            for page, (key, name) in zip(pages, (
                ("alice", "Alice Rivera"), ("bob", "Bob Chen"), ("carol", "Carol Patel"),
            )):
                trackers.append(PageErrorTracker(page, key))
                sign_in_via_google_oauth(page, server.base_url, key, name)
                dismiss_cookie_banner(page, accept=True)
            exercise(*pages, server, resend)
            for tracker in trackers:
                tracker.assert_clean()
        finally:
            browser.close()
            server.stop()
            oauth.stop()
            resend.stop()


if __name__ == "__main__":
    run()
    print("PASS: encrypted crash recovery, grouped and immediate mail, buyer privacy, preferences, six locales and RTL")
