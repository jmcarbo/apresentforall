#!/usr/bin/env python3
"""Exercise family photos in Chromium. Pass --proofs to regenerate the screenshots."""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw
from playwright.sync_api import Locator, Page, expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import (
    PROOFS_DIR,
    PageErrorTracker,
    RustAppServer,
    assert_all_visible_images_loaded,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
)
from mock_google_oauth import MockGoogleOAuthServer
from test_admin_group_avatars import make_portrait_png
from test_edit_wish_target import api_fetch_json, create_group_via_ui, join_group_via_ui


def make_landscape(path: Path) -> Path:
    """A local, non-square test upload with a recognizable sunset after center cropping."""
    image = Image.new("RGB", (320, 256), "#ffba81")
    draw = ImageDraw.Draw(image)
    draw.ellipse((118, 38, 202, 122), fill="#ffefb4")
    draw.polygon([(0, 156), (96, 68), (190, 163), (266, 91), (320, 144), (320, 256), (0, 256)], "#c55c50")
    draw.polygon([(0, 110), (144, 158), (253, 113), (320, 142), (320, 256), (0, 256)], "#38516b")
    draw.ellipse((-70, 180, 400, 360), fill="#163949")
    for x, y in ((51, 106), (83, 133), (218, 147), (255, 96)):
        draw.polygon([(x, y), (x - 26, 201), (x + 26, 201)], "#163949")
    image.save(path)
    return path


def post(page: Page, path: str, **body) -> dict:
    status, data = api_fetch_json(page, "POST", path, body or None)
    assert status in (200, 201), (path, status, data)
    return data


def prepare_circle(alice: Page, bob: Page) -> tuple[str, str, str]:
    group_id, code = create_group_via_ui(alice, "Winter gift exchange")
    join_group_via_ui(bob, code)
    group = f"/api/groups/{group_id}"
    for name in ("Chen", "Rivera", "Winters"):
        detail = post(alice, f"{group}/subgroups", name=f"{name} family")["group"]
    families = {sg["name"]: sg["id"] for sg in detail["subgroups"]}
    chen, rivera = families["Chen family"], families["Rivera family"]
    for page, family in ((alice, rivera), (bob, chen)):
        _, user = api_fetch_json(page, "GET", "/api/me")
        status, _ = api_fetch_json(
            page, "PUT", f"{group}/subgroups/assign",
            {"target_kind": "account_user", "target_id": user["id"], "subgroup_id": family},
        )
        assert status == 200
    for name, family in (("May Chen", chen), ("Leo Rivera", rivera), ("Nora Rivera", rivera)):
        post(alice, f"{group}/managed-persons", name=name, subgroup_id=family)
    post(alice, f"{group}/members", name="June Chen", email="june@example.com", subgroup_id=chen)
    wish = post(
        bob, f"{group}/presents", name="Family picnic set", description="For four",
        url="https://example.com/picnic", target_kind="subgroup", target_id=chen,
    )
    post(alice, f"{group}/presents/{wish['present']['id']}/claim")
    return group, chen, families["Winters family"]


def upload(page: Page, trigger: Locator, path: Path) -> str:
    trigger.click()
    page.set_input_files("#input-avatar-file", path)
    page.click("#btn-avatar-save")
    expect(page.locator("#modal-avatar")).to_be_hidden()
    expect(trigger).to_be_focused()
    src = trigger.locator("img").get_attribute("src")
    assert src and src.startswith("/api/avatars/")
    return src


def check_stack(container: Locator, member_photo: str) -> None:
    avatars = container.locator(".family-avatar-stack > .avatar")
    expect(avatars).to_have_count(3)
    expect(avatars.nth(0).locator("img")).to_have_attribute("src", member_photo)
    expect(avatars.nth(1)).to_have_text("MC")
    expect(avatars.nth(2)).to_have_text("JC")
    for avatar in avatars.all():
        expect(avatar).to_be_visible()


def check_stack_bounds(container: Locator) -> None:
    assert container.evaluate("""container => {
        const box = container.getBoundingClientRect();
        const avatars = Array.from(container.querySelectorAll('.family-avatar-stack > .avatar'));
        return avatars.every(avatar => {
            const r = avatar.getBoundingClientRect();
            return r.width > 0 && r.height > 0 && r.left >= box.left && r.right <= box.right
                && r.top >= box.top && r.bottom <= box.bottom;
        });
    }"""), f"Stack escaped the {container}"


def check_family_visual(container: Locator, member_photo: str, photo: str | None) -> None:
    expect(container).to_be_visible()
    if photo:
        expect(container.locator(".avatar--family > img")).to_have_attribute("src", photo)
        expect(container.locator(".family-avatar-stack")).to_have_count(0)
    else:
        check_stack(container, member_photo)


def check_surfaces(page: Page, family: str, member_photo: str, photo: str | None = None) -> None:
    for tab, selector in (
        ("others-wishlists", f'.filter-pill[data-member-id="subgroup:{family}"]'),
        ("others-wishlists", f'[data-recipient-key="subgroup:{family}"] .recipient-header'),
        ("my-buying", ".buying-item__meta-row"),
        ("group-status", f'[data-status-subgroup-id="{family}"] .status-subgroup-card__identity'),
    ):
        page.click(f"#tab-{tab}")
        check_family_visual(page.locator(selector), member_photo, photo)
        assert_no_horizontal_overflow(page, tab)
        assert_all_visible_images_loaded(page, tab)
    page.click("#tab-people-families")

    # Highlighted text confirms that the results came from the filtered query.
    page.keyboard.press("Control+k")
    page.click('#global-search-entity-facets [data-search-entity="subgroup"]')
    page.fill("#global-search-input", "Chen family")
    result = page.locator('#global-search-results [data-entity-kind="subgroup"]')
    expect(result.locator(".search-result-item__title mark").first).to_be_visible()
    expect(page.locator("#global-search-results .search-result-item")).to_have_count(1)
    expect(result.locator(".search-result-item__title")).to_have_text("Chen family")
    check_family_visual(result, member_photo, photo)
    if not photo:
        check_stack_bounds(result)
    assert_no_horizontal_overflow(page, "family search result")
    assert_all_visible_images_loaded(page, "family search result")

    # Reopen before the old close event is handled. Deliver the stale event while
    # the new fetch is still pending, even on a fast local server.
    page.evaluate("""() => {
        const dialog = document.getElementById('modal-global-search');
        dialog.close();
        document.getElementById('btn-global-search').click();
        dialog.dispatchEvent(new Event('close'));
    }""")
    expect(result.locator(".search-result-item__title")).to_have_text("Chen family")
    check_family_visual(result, member_photo, photo)
    expect(page.locator("#global-search-input")).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator("#modal-global-search")).to_be_hidden()


def capture(page: Page, selector: str, name: str) -> None:
    if "--proofs" in sys.argv:
        page.evaluate("document.getElementById('toast-container').replaceChildren()")
        page.mouse.move(0, 0)
        element = page.locator(selector)
        element.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
        box = element.bounding_box()
        assert box
        margin = 10
        clip = {
            "x": box["x"] - margin,
            "y": box["y"] - margin,
            "width": box["width"] + margin * 2,
            "height": box["height"] + margin * 2,
        }
        page.screenshot(path=PROOFS_DIR / f"family_photo_{name}.png", animations="disabled", clip=clip)


def exercise(alice: Page, bob: Page, server: RustAppServer, work: Path) -> None:
    group, chen, empty = prepare_circle(alice, bob)
    trigger = alice.locator(f'.subgroup-card .avatar-trigger[data-avatar-id="{chen}"]')
    empty_trigger = alice.locator(f'.subgroup-card .avatar-trigger[data-avatar-id="{empty}"]')
    portrait = make_portrait_png(work / "portrait.png", bg=(223, 237, 228), accent=(38, 111, 85))
    landscape = make_landscape(work / "sunset.png")
    alice.reload()
    alice.click("#tab-people-families")
    member_trigger = alice.locator('#people-list .avatar-trigger[data-avatar-target="member"]')
    member_photo = upload(alice, member_trigger, portrait)
    check_stack(trigger, member_photo)
    expect(empty_trigger.locator(".avatar--family > svg")).to_be_visible()
    expect(empty_trigger.locator(".family-avatar-stack")).to_have_count(0)

    # Matching one person must keep every family member in the resulting stack.
    search = alice.locator('#toolbar-subgroups [data-toolbar-role="search"]')
    grouping = alice.locator('#toolbar-subgroups [data-toolbar-role="group-select"]')
    expect(search).to_be_visible()
    search.fill("May Chen")
    expect(alice.locator("#subgroups-grid .subgroup-card")).to_have_count(1)
    check_stack(trigger, member_photo)
    grouping.select_option("size_tier")
    check_stack(trigger, member_photo)
    grouping.select_option("none")
    search.clear()
    expect(alice.locator("#subgroups-grid .subgroup-card")).to_have_count(3)

    # A staged image is local to this editor session.
    trigger.press("Enter")
    check_stack(alice.locator("#avatar-modal-preview"), member_photo)
    expect(alice.locator("#btn-avatar-remove")).to_be_hidden()
    alice.set_input_files("#input-avatar-file", landscape)
    expect(alice.locator("#btn-avatar-save")).to_be_enabled()
    # Decoding can retain picker focus or move it to the newly enabled save button.
    expect(alice.locator("#btn-avatar-save:focus, #btn-avatar-choose-file:focus")).to_be_visible()
    staged_image = alice.locator("#avatar-modal-preview img").element_handle()
    alice.click("#btn-avatar-cancel")
    expect(trigger).to_be_focused()
    check_stack(trigger, member_photo)

    # A late error on the discarded image must not replace the next family's preview.
    empty_trigger.click()
    staged_image.dispatch_event("error")
    expect(alice.locator("#avatar-modal-preview .avatar--family > svg")).to_be_visible()
    expect(alice.locator("#btn-avatar-save")).to_be_disabled()
    alice.click("#btn-avatar-cancel")

    first = upload(alice, trigger, portrait)
    photo = upload(alice, trigger, landscape)
    assert len({photo, first, member_photo}) == 3
    check_surfaces(alice, chen, member_photo, photo)
    capture(alice, "#subgroups-section", "desktop")

    server.restart()
    alice.reload()
    alice.click("#tab-people-families")
    expect(trigger.locator(".avatar--family > img")).to_have_attribute("src", photo)
    assert_all_visible_images_loaded(alice, "after restart")

    # Simulate a successful response with undecodable image data, then recover.
    alice.route(f"**{photo}", lambda route: route.fulfill(content_type="image/png", body=b"invalid"))
    alice.reload()
    alice.click("#tab-people-families")
    check_stack(trigger, member_photo)
    alice.unroute(f"**{photo}")
    alice.reload()
    alice.click("#tab-people-families")

    alice.set_viewport_size({"width": 390, "height": 844})
    box = trigger.bounding_box()
    assert box and min(box["width"], box["height"]) >= 44
    trigger.click()
    expect(alice.locator("#avatar-modal-preview img")).to_have_attribute("src", photo)
    expect(alice.locator("#btn-avatar-remove")).to_be_visible()
    expect(alice.locator("#modal-avatar .avatar-privacy-note__text")).to_contain_text("this circle only")
    assert_no_horizontal_overflow(alice, "family photo editor")
    if "--proofs" in sys.argv:
        alice.set_viewport_size({"width": 390, "height": 1050})
        capture(alice, "#modal-avatar", "editor")
        alice.set_viewport_size({"width": 390, "height": 844})
    alice.click("#btn-avatar-remove")
    expect(trigger).to_be_focused()
    check_stack(trigger, member_photo)
    check_surfaces(alice, chen, member_photo)
    capture(alice, f'.subgroup-card[data-subgroup-id="{chen}"]', "restored")

    # The same editor and current member stack are available to non-admins.
    bob.reload()
    bob.click("#tab-people-families")
    bob_trigger = bob.locator(f'.subgroup-card .avatar-trigger[data-avatar-id="{chen}"]')
    check_stack(bob_trigger, member_photo)
    check_large_family(alice, bob, group, chen, bob_trigger)
    upload(bob, bob_trigger, landscape)


def check_large_family(alice: Page, bob: Page, group: str, chen: str, bob_trigger: Locator) -> None:
    """Exercise a multi-row stack in both writing directions with no truncation."""
    for name in ("Kai", "Sam", "Ari", "Finn", "Dara", "Laia", "Noa", "Ola"):
        post(alice, f"{group}/managed-persons", name=f"{name} Chen", subgroup_id=chen)
    bob.set_viewport_size({"width": 390, "height": 844})
    bob.reload()
    bob.click("#tab-people-families")
    for locale in ("en", "es", "ca", "de", "fr", "ar"):
        bob.select_option('#app-view select[data-locale-select="true"]', locale)
        expect(bob.locator("html")).to_have_attribute("lang", locale)
        if locale == "ar":
            expect(bob.locator("html")).to_have_attribute("dir", "rtl")
        expect(bob_trigger).to_have_accessible_name(re.compile("Chen family"))
        avatars = bob_trigger.locator(".family-avatar-stack > .avatar")
        expect(avatars).to_have_count(11)
        check_stack_bounds(bob_trigger)
        assert_no_horizontal_overflow(bob, f"large family in {locale}")
        if locale == "ar":
            capture(bob, f'.subgroup-card[data-subgroup-id="{chen}"]', "rtl")
        bob_trigger.click()
        title = bob.locator("#modal-avatar-title").inner_text()
        assert title and "avatar." not in title
        if locale == "ar":
            assert re.search(r"[\u0600-\u06FF]", title)
        expect(bob.locator("#avatar-modal-preview .family-avatar-stack > .avatar")).to_have_count(11)
        assert_no_horizontal_overflow(bob, f"large family photo editor in {locale}")
        bob.click("#btn-avatar-cancel")


def run() -> None:
    with tempfile.TemporaryDirectory(prefix="apfa_family_photos_") as tmp, sync_playwright() as pw:
        browser = launch_chromium(pw)
        oauth = MockGoogleOAuthServer().start()
        server = RustAppServer(Path(tmp) / "data", oauth.auth_url, oauth.token_url, oauth.userinfo_url)
        try:
            server.start()
            alice, bob = (create_context(browser).new_page() for _ in range(2))
            trackers = [PageErrorTracker(alice, "alice"), PageErrorTracker(bob, "bob")]
            for page, key, name in ((alice, "alice", "Alice Rivera"), (bob, "bob", "Bob Chen")):
                sign_in_via_google_oauth(page, server.base_url, key, name)
                dismiss_cookie_banner(page)
            exercise(alice, bob, server, Path(tmp))
            for tracker in trackers:
                tracker.assert_clean()
        finally:
            browser.close()
            server.stop()
            oauth.stop()
    print("PASS: family photo upload, replacement, persistence and member stacks")


if __name__ == "__main__":
    run()
