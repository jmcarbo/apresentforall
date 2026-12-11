"""
Comprehensive Playwright E2E Test Suite for Group Status Page:
Graphical Group & Subgroup Overview, Missing Actions Spotlight,
Zero Individual Bought-Gift Disclosure, Unconditional Surprise Shield,
and Zero Individual Budget Disclosure.

Exercises the REAL compiled Rust server against:
  - Local Google OAuth 2.0 + PKCE (S256) Test Identity Provider (Alice, Bob, Carol, Dave)
  - Local Boutique Product Store Server (`mock_store_server.py`)
  - Real plain-file JSON persistence + full hard Rust server restart

Run directly:
  python3 tests/e2e/test_group_status.py
"""

from __future__ import annotations

import json
import os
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
    RustAppServer,
    assert_no_horizontal_overflow,
    create_context,
    dismiss_cookie_banner,
    launch_chromium,
    sign_in_via_google_oauth,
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
    scan_json_for_keys,
)

FORBIDDEN_STATUS_WIRE_KEYS = (
    "purchased",
    "purchased_count",
    "bought_count",
    "claimed_by",
    "claimed_by_id",
    "claimed_by_name",
    "claimed_by_me",
    "is_claimed",
    "claimed_at",
    "buyer",
    "budget",
    "total_budget_cents",
    "subgroup_budgets",
    "remaining_cents",
    "committed_cents",
    "purchased_cents",
    "invite_code",
    "reveal_own_claims",
    "email",
    "contact_email",
    "notes",
    "google_sub",
    "parental_consent_attested",
)

RAW_I18N_KEY_RE = re.compile(
    r"\b(?:status|tabs|people|admin|role|app|mail|a11y|cookie|legal)\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\b"
)
ARABIC_SCRIPT_RE = re.compile(r"[\u0600-\u06FF]")


def assert_status_payload_private(payload: Any, forbidden_substrings: list[str]) -> None:
    leaked_keys = scan_json_for_keys(payload, FORBIDDEN_STATUS_WIRE_KEYS)
    assert not leaked_keys, f"Group Status JSON leaked forbidden keys: {leaked_keys}"
    raw = json.dumps(payload)
    for token in forbidden_substrings:
        assert token not in raw, f"Group Status JSON leaked forbidden token '{token}'"


def run_suite() -> dict[str, Any]:
    enable_dave_oauth_persona()

    results: list[dict[str, Any]] = []
    audit: dict[str, Any] = {
        "wcag_checks": [],
        "fitts_checks": [],
        "responsive_checks": [],
        "privacy_checks": [],
        "i18n_checks": [],
    }

    def record(name: str, passed: bool, details: str = "") -> None:
        results.append({"name": name, "passed": passed, "details": details})
        tag = "PASS" if passed else "FAIL"
        print(f"  [{tag}] {name}" + (f" — {details}" if details else ""))

    with tempfile.TemporaryDirectory(prefix="apfa_status_e2e_") as tmp_dir:
        data_dir = Path(tmp_dir) / "data"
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
                ctx_alice = create_context(browser, viewport={"width": 1440, "height": 900})
                ctx_bob = create_context(browser, viewport={"width": 1440, "height": 900})
                ctx_carol = create_context(browser, viewport={"width": 1440, "height": 900})
                ctx_dave = create_context(browser, viewport={"width": 1440, "height": 900})

                page_alice = ctx_alice.new_page()
                page_bob = ctx_bob.new_page()
                page_carol = ctx_carol.new_page()
                page_dave = ctx_dave.new_page()

                trackers = [
                    PageErrorTracker(page_alice, "alice"),
                    PageErrorTracker(page_bob, "bob"),
                    PageErrorTracker(page_carol, "carol"),
                    PageErrorTracker(page_dave, "dave"),
                ]

                def api_call(page: Page, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
                    return api_request_json(page, method, f"{server.base_url}{path}", body)

                # -----------------------------------------------------------
                # 1. Solo circle initial state & Missing Actions Spotlight
                # -----------------------------------------------------------
                sign_in_via_google_oauth(page_alice, server.base_url, "alice", "Alice Rivera")
                dismiss_cookie_banner(page_alice, accept=False)
                group_id, invite_code = create_circle(
                    page_alice,
                    "Solstice Circle 2026",
                    "Warm family & friends gift exchange",
                    first_circle=True,
                )

                open_tab(page_alice, "tab-group-status")
                page_alice.wait_for_selector("#status-missing-actions-section")
                assert page_alice.locator('[data-action-kind="group_needs_members"]').is_visible()
                assert page_alice.locator('[data-action-kind="viewer_missing_wishes"]').is_visible()
                assert "No wishes from other people yet" in page_alice.locator("#gauge-others-coverage").inner_text()
                record(
                    "1. Solo circle shows high-priority Missing Actions & NoEligibleWishes",
                    True,
                    "group_needs_members + viewer_missing_wishes visible (with Reject-All cookies)",
                )

                # -----------------------------------------------------------
                # 2. Subgroups, members, COPPA minor (no-login) & pending invite
                # -----------------------------------------------------------
                sign_in_via_google_oauth(page_bob, server.base_url, "bob", "Bob Chen")
                dismiss_cookie_banner(page_bob, accept=False)
                join_circle_by_code(page_bob, invite_code, "Solstice Circle 2026")
                sign_in_via_google_oauth(page_carol, server.base_url, "carol", "Carol Patel")
                dismiss_cookie_banner(page_carol, accept=False)
                join_circle_by_code(page_carol, invite_code, "Solstice Circle 2026")

                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-people-families")
                create_subgroup_ui(page_alice, "Rivera Family", "Alice & Leo")
                create_subgroup_ui(page_alice, "Chen Family", "Bob & Dave")
                create_subgroup_ui(page_alice, "Patel Family", "Awaiting members")

                # Fetch subgroup & member IDs
                _, gdetail = api_call(page_alice, "GET", f"/api/groups/{group_id}")
                sg_by_name = {sg["name"]: sg["id"] for sg in gdetail["group"]["subgroups"]}
                sg_rivera = sg_by_name["Rivera Family"]
                sg_chen = sg_by_name["Chen Family"]
                member_by_name = {m["name"]: m["id"] for m in gdetail["group"]["members"]}

                assign_member_subgroup_ui(page_alice, member_by_name["Alice Rivera"], "Rivera Family")
                assign_member_subgroup_ui(page_alice, member_by_name["Bob Chen"], "Chen Family")
                # Carol stays unassigned on purpose!

                st, mp1 = api_call(
                    page_alice,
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
                assert st == 201
                leo_id = [p["id"] for p in mp1["group"]["managed_persons"] if p["name"] == "Leo Rivera"][0]

                st, mp2 = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/managed-persons",
                    {"name": "Maya Guest", "notes": "Niece", "subgroup_id": None},
                )
                assert st == 201
                maya_id = [p["id"] for p in mp2["group"]["managed_persons"] if p["name"] == "Maya Guest"][0]

                st, _ = api_call(
                    page_alice,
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
                assert st == 201

                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-group-status")

                # Verify graphical SVG charts, COPPA minor badge & cards
                assert page_alice.locator("#status-gauges-grid svg.status-donut").count() == 3
                assert page_alice.locator("#status-subgroup-chart-body svg.status-chart-svg--desktop").count() == 1
                assert page_alice.locator("#status-subgroups-grid .status-subgroup-card").count() == 4
                assert page_alice.locator("#status-subgroups-grid .status-mini-tag--minor").count() == 1
                for kind in (
                    "viewer_missing_wishes",
                    "members_missing_wishes",
                    "managed_persons_missing_wishes",
                    "pending_members_waiting",
                    "empty_subgroups",
                    "subgroups_missing_wishes",
                    "unassigned_people",
                ):
                    assert page_alice.locator(f'[data-action-kind="{kind}"]').is_visible(), f"Missing action {kind} not shown"
                record(
                    "2. Graphical SVG charts, COPPA minor badge, subgroup cards & Missing Actions render",
                    True,
                    "3 donut gauges, dual-channel SVG bar chart, 4 family/unassigned cards, COPPA minor badge, 7 missing actions",
                )

                # -----------------------------------------------------------
                # 3. One-click Missing Action CTAs, focus restoration & live update
                # -----------------------------------------------------------
                page_alice.locator('[data-action-kind="empty_subgroups"] button[data-action="status-resolve"]').click()
                assert page_alice.locator("#tab-people-families").get_attribute("aria-selected") == "true"
                active_tag = page_alice.evaluate("document.activeElement?.tagName || ''")
                assert active_tag and active_tag != "BODY", f"Focus dropped to {active_tag} after CTA"
                open_tab(page_alice, "tab-group-status")

                page_alice.locator('[data-action-kind="viewer_missing_wishes"] button[data-action="status-resolve"]').click()
                assert page_alice.locator("#tab-my-wishlist").get_attribute("aria-selected") == "true"
                assert page_alice.evaluate("document.activeElement?.id") == "input-present-url"

                # Add Alice's personal wish & Rivera Family shared wish
                st, p_alice = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Ceramic Pour-Over Kettle",
                        "description": "Matte cream finish",
                        "url": f"{store.base_url}/products/kettle",
                        "price_cents": 6800,
                    },
                )
                assert st == 201
                alice_present_id = p_alice["present"]["id"]

                st, p_rivera = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Rivera Family Espresso Cups",
                        "description": "Set of 4 handmade stoneware cups",
                        "url": f"{store.base_url}/products/espresso",
                        "price_cents": 8400,
                        "target": {"kind": "subgroup", "id": sg_rivera},
                    },
                )
                assert st == 201
                rivera_present_id = p_rivera["present"]["id"]

                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-group-status")
                assert page_alice.locator('[data-action-kind="viewer_missing_wishes"]').count() == 0
                record(
                    "3. One-click Missing Action CTA resolves viewer_missing_wishes live",
                    True,
                    "navigated to My Wishlist composer and cleared viewer_missing_wishes",
                )

                # -----------------------------------------------------------
                # 4. Small-N Privacy Suppression (< 3 eligible wishes)
                # -----------------------------------------------------------
                st, p_bob = api_call(
                    page_bob,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Cast Iron Dutch Oven",
                        "description": "Deep forest enamel",
                        "url": f"{store.base_url}/products/dutch-oven",
                        "price_cents": 9500,
                    },
                )
                assert st == 201
                bob_present_id = p_bob["present"]["id"]

                st, p_leo = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Wooden Train Adventure Set",
                        "description": "42 maple pieces",
                        "url": f"{store.base_url}/products/train",
                        "price_cents": 4200,
                        "target": {"kind": "managed_person", "id": leo_id},
                    },
                )
                assert st == 201
                leo_present_id = p_leo["present"]["id"]

                _, small_n_before = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert small_n_before["status"]["coordination"]["visibility"] == "suppressed_small_sample"
                assert "claimed_wish_count" not in small_n_before["status"]["coordination"]
                assert "unclaimed_wish_count" not in small_n_before["status"]["coordination"]
                assert "coverage_percent" not in small_n_before["status"]["coordination"]

                # Alice claims & marks Bob's gift purchased -> small-N status MUST NOT change!
                st, _ = api_call(page_alice, "POST", f"/api/groups/{group_id}/presents/{bob_present_id}/claim")
                assert st == 200
                st, _ = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/presents/{bob_present_id}/purchase",
                    {"purchased": True},
                )
                assert st == 200

                _, small_n_after = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert small_n_before == small_n_after, "Small-N (<3) status leaked claim/purchase!"
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-group-status")
                assert "Hidden" in page_alice.locator("#gauge-others-coverage").inner_text()
                record(
                    "4. Small-N Suppression (< 3 wishes) hides claim coverage & blocks inference",
                    True,
                    "suppressed_small_sample, 0 claim keys on wire, identical before/after buy",
                )

                # -----------------------------------------------------------
                # 5. Self-Claim Subtraction Guard + Aggregated coverage + Purchased-State invariance
                # -----------------------------------------------------------
                st, p_carol = api_call(
                    page_carol,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Merino Wool Throw",
                        "description": "Oatmeal herringbone",
                        "url": f"{store.base_url}/products/throw",
                        "price_cents": 7600,
                    },
                )
                assert st == 201
                carol_present_id = p_carol["present"]["id"]

                # With 3 eligible wishes where Alice herself claimed 1 (Bob's), only 2 non-viewer wishes remain (< 3),
                # so Alice's self-claim subtraction guard MUST keep coordination suppressed!
                _, self_claim_guarded = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert self_claim_guarded["status"]["coordination"]["visibility"] == "suppressed_small_sample"

                # Add a 4th eligible wish (Bob's 2nd wish) so non-viewer pool reaches 3 >= threshold
                st, p_bob2 = api_call(
                    page_bob,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Artisan Pour-Over Carafe",
                        "description": "Hand-blown borosilicate glass",
                        "url": f"{store.base_url}/products/carafe",
                        "price_cents": 4400,
                    },
                )
                assert st == 201

                # Carol claims Leo's wish (not purchased yet) -> 2 of 4 covered (50%)
                st, _ = api_call(page_carol, "POST", f"/api/groups/{group_id}/presents/{leo_present_id}/claim")
                assert st == 200
                _, agg_claimed = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert agg_claimed["status"]["coordination"]["visibility"] == "aggregated"
                assert agg_claimed["status"]["coordination"]["claimed_wish_count"] == 2
                assert agg_claimed["status"]["coordination"]["unclaimed_wish_count"] == 2
                assert agg_claimed["status"]["coordination"]["coverage_percent"] == 50

                # Carol marks Leo's wish as purchased -> Alice's status MUST stay byte-for-byte identical!
                st, _ = api_call(
                    page_carol,
                    "POST",
                    f"/api/groups/{group_id}/presents/{leo_present_id}/purchase",
                    {"purchased": True},
                )
                assert st == 200
                _, agg_purchased = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert agg_claimed == agg_purchased, "Marking another gift purchased leaked into Group Status!"
                record(
                    "5. Self-Claim Guard, Aggregated coverage & Purchased-State Non-Interference",
                    True,
                    "pool=2 suppressed, 2/4 covered (50%), byte-identical before & after Carol marked Leo's gift purchased",
                )

                # -----------------------------------------------------------
                # 6. Unconditional Surprise Shield (even with admin reveal ON)
                # -----------------------------------------------------------
                st, _ = api_call(page_bob, "POST", f"/api/groups/{group_id}/presents/{alice_present_id}/claim")
                assert st == 200
                st, _ = api_call(
                    page_bob,
                    "POST",
                    f"/api/groups/{group_id}/presents/{alice_present_id}/purchase",
                    {"purchased": True},
                )
                assert st == 200
                st, _ = api_call(page_carol, "POST", f"/api/groups/{group_id}/presents/{rivera_present_id}/claim")
                assert st == 200
                st, _ = api_call(
                    page_carol,
                    "POST",
                    f"/api/groups/{group_id}/presents/{rivera_present_id}/purchase",
                    {"purchased": True},
                )
                assert st == 200
                # Turn ON admin reveal_own_claims for Alice — Group Status MUST STILL remain 100% invariant!
                st, _ = api_call(
                    page_alice,
                    "PUT",
                    f"/api/groups/{group_id}/admin/surprise-shield",
                    {"reveal_own_claims": True},
                )
                assert st == 200

                _, after_shielded_buys = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert agg_purchased == after_shielded_buys, "Surprise Shield violated on Group Status!"
                record(
                    "6. Unconditional Surprise Shield (personal + family + unhidden admin)",
                    True,
                    "byte-identical wire JSON after Alice's personal & Rivera family wishes were bought + reveal=true",
                )

                # -----------------------------------------------------------
                # 7. Zero Individual Budget Disclosure
                # -----------------------------------------------------------
                for page_u, total_b, sg_b in (
                    (page_alice, 25000, 10000),
                    (page_bob, 18000, 8000),
                    (page_carol, 42000, 15000),
                ):
                    st, _ = api_call(
                        page_u,
                        "PUT",
                        f"/api/groups/{group_id}/my-budget",
                        {"total_budget_cents": total_b, "subgroup_budgets": {sg_rivera: sg_b}},
                    )
                    assert st == 200

                _, after_budgets = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert after_shielded_buys == after_budgets, "Private budgets leaked into Group Status!"
                assert_status_payload_private(
                    after_budgets,
                    [
                        invite_code,
                        "alice@example.com",
                        "bob@example.com",
                        "carol@example.com",
                        "dave.lin@example.com",
                        "Ceramic Pour-Over Kettle",
                        "Rivera Family Espresso Cups",
                        "Cast Iron Dutch Oven",
                        "Wooden Train Adventure Set",
                        "Merino Wool Throw",
                        "25000",
                        "18000",
                        "42000",
                    ],
                )
                audit["privacy_checks"].append({"name": "wire_zero_bought_zero_budget", "passed": True})
                record(
                    "7. Zero Individual Budget Disclosure & Strict Wire Negative Scan",
                    True,
                    "3 members set private budgets -> byte-identical GET /status, 0 forbidden keys/strings",
                )

                # -----------------------------------------------------------
                # 8. Responsive (1440 / 768 / 390), 5-Tab Height, Fitts & WCAG
                # -----------------------------------------------------------
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-group-status")
                page_alice.wait_for_selector("#status-gauges-grid .status-gauge-card")

                # Desktop 1440x900
                assert_no_horizontal_overflow(page_alice, "desktop-1440-status")
                audit["responsive_checks"].append({"viewport": "1440x900", "overflow_px": 0})

                # WCAG AA/AAA contrast measurements on live rendered Group Status elements
                wcag_targets = [
                    ("#status-privacy-banner .shield-banner__title", "Privacy Banner Title", 4.5),
                    ("#status-missing-actions-title", "Missing Actions Heading", 4.5),
                    ("#status-missing-actions-list .status-action-card__title", "Action Card Title", 4.5),
                    ("#status-missing-actions-list .status-badge", "Action Priority Badge", 4.5),
                    ("#status-subgroups-grid .status-subgroup-card__title", "Subgroup Card Title", 4.5),
                    ("#status-kpi-grid .status-kpi-card__value", "KPI Snapshot Value", 4.5),
                    ("#badge-group-status", "Group Status Tab Badge", 4.5),
                ]
                for sel, label, min_ratio in wcag_targets:
                    c = measure_contrast(page_alice, sel, label)
                    assert c["contrast_ratio"] >= min_ratio, f"WCAG contrast fail on {label}: {c}"
                    audit["wcag_checks"].append(c)

                # Fitts's Law >= 44px touch targets
                fitts_targets = [
                    ("#tab-group-status", "Group Status Tab"),
                    ("#btn-refresh-group-status", "Refresh Status Button"),
                    ('#status-missing-actions-list button[data-action="status-resolve"]', "Missing Action CTA"),
                    ('#status-subgroups-grid button[data-action="status-view-subgroup"]', "Subgroup View CTA"),
                ]
                for sel, label in fitts_targets:
                    h = measure_height(page_alice, sel)
                    assert h >= 44.0, f"Fitts target fail on {label}: {h}px < 44px"
                    audit["fitts_checks"].append({"label": label, "selector": sel, "height_px": round(h, 1)})

                # Tablet 768x1024
                page_alice.set_viewport_size({"width": 768, "height": 1024})
                page_alice.wait_for_timeout(150)
                assert_no_horizontal_overflow(page_alice, "tablet-768-status")
                audit["responsive_checks"].append({"viewport": "768x1024", "overflow_px": 0})

                # Mobile 390x844 (including strict 5-tab bar height <= 140px & tab height >= 48px!)
                page_alice.set_viewport_size({"width": 390, "height": 844})
                page_alice.wait_for_timeout(150)
                assert_no_horizontal_overflow(page_alice, "mobile-390-status")
                tabs_box = page_alice.locator(".workspace-tabs").bounding_box()
                assert tabs_box is not None and tabs_box["height"] <= 140.0, (
                    f"Mobile 390px .workspace-tabs height {tabs_box} > 140px!"
                )
                for tid in ("tab-my-wishlist", "tab-others-wishlists", "tab-my-buying", "tab-people-families", "tab-group-status"):
                    tbox = page_alice.locator(f"#{tid}").bounding_box()
                    assert tbox is not None and tbox["height"] >= 48.0, f"Mobile tab #{tid} height {tbox} < 48px"
                assert page_alice.locator("#status-subgroup-chart-body .status-chart-mobile").is_visible()
                audit["responsive_checks"].append(
                    {"viewport": "390x844", "overflow_px": 0, "tabs_bar_height_px": round(tabs_box["height"], 1)}
                )
                page_alice.set_viewport_size({"width": 1440, "height": 900})
                record(
                    "8. Responsive (1440/768/390), 5-Tab Bar <=140px, Fitts >=44px & WCAG AA/AAA",
                    True,
                    f"mobile tabs={tabs_box['height']:.1f}px, {len(audit['wcag_checks'])} WCAG & {len(audit['fitts_checks'])} Fitts checks passed",
                )

                # -----------------------------------------------------------
                # 8b. 6-Locale i18n, Arabic RTL Mirrored SVG & Zero Key Leaks
                # -----------------------------------------------------------
                for loc in ("es", "ca", "fr", "de", "ar"):
                    page_alice.select_option("#lang-select-app", loc)
                    page_alice.wait_for_timeout(120)
                    expected_dir = "rtl" if loc == "ar" else "ltr"
                    assert page_alice.evaluate("document.documentElement.dir") == expected_dir
                    assert page_alice.evaluate("document.documentElement.lang") == loc
                    status_text = page_alice.locator("#panel-group-status").inner_text()
                    tab_text = page_alice.locator("#tab-group-status").inner_text()
                    leaked_keys = RAW_I18N_KEY_RE.findall(status_text + "\n" + tab_text)
                    assert not leaked_keys, f"Raw i18n keys leaked in locale={loc}: {leaked_keys}"
                    assert_no_horizontal_overflow(page_alice, f"desktop-1440-status-{loc}")

                    if loc == "ar":
                        assert ARABIC_SCRIPT_RE.search(status_text), "Expected authentic Arabic text in Group Status"
                        assert ARABIC_SCRIPT_RE.search(tab_text), "Expected authentic Arabic text in Group Status tab"
                        # Verify desktop SVG chart mirrors cleanly in RTL with zero clipped text
                        svg_geom = page_alice.evaluate(
                            """() => {
                                const svg = document.querySelector('#status-subgroup-chart-body svg.status-chart-svg--desktop');
                                if (!svg) return null;
                                const svgRect = svg.getBoundingClientRect();
                                const texts = Array.from(svg.querySelectorAll('text')).map(el => {
                                    const r = el.getBoundingClientRect();
                                    return {
                                        text: el.textContent,
                                        left: r.left - svgRect.left,
                                        right: r.right - svgRect.left,
                                        width: r.width,
                                    };
                                });
                                return {
                                    direction: svg.getAttribute('direction'),
                                    svgWidth: svgRect.width,
                                    texts,
                                };
                            }"""
                        )
                        assert svg_geom is not None and svg_geom["direction"] == "rtl", f"SVG RTL missing: {svg_geom}"
                        for item in svg_geom["texts"]:
                            assert item["left"] >= -2.0 and item["right"] <= svg_geom["svgWidth"] + 2.0, (
                                f"Arabic RTL SVG text clipped outside viewBox: {item} (svgWidth={svg_geom['svgWidth']})"
                            )

                    if loc in ("de", "ar"):
                        page_alice.set_viewport_size({"width": 390, "height": 844})
                        page_alice.wait_for_timeout(120)
                        assert_no_horizontal_overflow(page_alice, f"mobile-390-status-{loc}")
                        page_alice.set_viewport_size({"width": 1440, "height": 900})
                        page_alice.wait_for_timeout(100)

                    audit["i18n_checks"].append({"locale": loc, "dir": expected_dir, "raw_key_leaks": 0})

                # Switch back to English before remaining English assertions
                page_alice.select_option("#lang-select-app", "en")
                page_alice.wait_for_timeout(120)
                record(
                    "8b. 6-Locale i18n (EN/ES/CA/FR/DE/AR) & Arabic RTL Mirrored SVG Chart",
                    True,
                    "0 raw key leaks across all 6 locales, 0px overflow (DE/AR 1440+390), Arabic RTL SVG unclipped",
                )

                # -----------------------------------------------------------
                # 8c. WCAG 2.2 AA / EAA High Contrast AAA + 130% + Reading + Reduced Motion
                # -----------------------------------------------------------
                page_alice.click("#btn-a11y-app")
                page_alice.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)
                page_alice.check("#toggle-a11y-high-contrast")
                page_alice.select_option("#select-a11y-text-scale", "130")
                page_alice.check("#toggle-a11y-reading-spacing")
                page_alice.check("#toggle-a11y-reduced-motion")
                page_alice.keyboard.press("Escape")
                page_alice.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)
                page_alice.wait_for_timeout(120)

                assert_no_horizontal_overflow(page_alice, "desktop-1440-status-hc-130-reading")
                hc_title = measure_contrast(page_alice, "#status-missing-actions-title", "HC Missing Actions Heading")
                assert hc_title["contrast_ratio"] >= 7.0, f"Expected AAA >= 7:1 in High Contrast mode: {hc_title}"

                page_alice.set_viewport_size({"width": 390, "height": 844})
                page_alice.wait_for_timeout(150)
                assert_no_horizontal_overflow(page_alice, "mobile-390-status-hc-130-reading")
                page_alice.set_viewport_size({"width": 1440, "height": 900})

                # Reset accessibility defaults
                page_alice.click("#btn-a11y-app")
                page_alice.wait_for_selector("#modal-a11y[open]", state="visible", timeout=5000)
                page_alice.click("#btn-a11y-reset")
                page_alice.keyboard.press("Escape")
                page_alice.wait_for_selector("#modal-a11y[open]", state="hidden", timeout=5000)
                record(
                    "8c. High Contrast AAA (>=7:1), 130% Scale, Reading Spacing & Reduced Motion",
                    True,
                    f"HC title={hc_title['contrast_ratio']}:1 AAA, 0px overflow on 1440 & 390",
                )

                # -----------------------------------------------------------
                # 9. All Caught Up Celebration State
                # -----------------------------------------------------------
                # Dave signs in (auto-joins Chen Family), adds a priced wish; Maya gets a priced wish;
                # Carol gets assigned to Patel Family; Alice claims Carol's wish!
                sign_in_via_google_oauth(page_dave, server.base_url, "dave", "Dave Lin")
                dismiss_cookie_banner(page_dave, accept=False)
                st, _ = api_call(
                    page_dave,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Leather Travel Journal",
                        "description": "Refillable A5",
                        "url": f"{store.base_url}/products/journal",
                        "price_cents": 3800,
                    },
                )
                assert st == 201
                st, _ = api_call(
                    page_alice,
                    "POST",
                    f"/api/groups/{group_id}/presents",
                    {
                        "name": "Watercolor Painting Kit",
                        "description": "24-pan studio tin",
                        "url": f"{store.base_url}/products/paint",
                        "price_cents": 2900,
                        "target": {"kind": "managed_person", "id": maya_id},
                    },
                )
                assert st == 201

                # Assign Carol & Maya to Patel Family so Patel is no longer empty & nobody is unassigned
                sg_patel = sg_by_name["Patel Family"]
                _, gd2 = api_call(page_alice, "GET", f"/api/groups/{group_id}")
                carol_id = [m["id"] for m in gd2["group"]["members"] if m["name"] == "Carol Patel"][0]
                for tk, tid in (("account_user", carol_id), ("managed_person", maya_id)):
                    st, _ = api_call(
                        page_alice,
                        "PUT",
                        f"/api/groups/{group_id}/subgroups/assign",
                        {"target_kind": tk, "target_id": tid, "subgroup_id": sg_patel},
                    )
                    assert st == 200

                # Claim remaining open eligible wishes for Alice (Carol, Dave, Maya)
                _, others_for_alice = api_call(page_alice, "GET", f"/api/groups/{group_id}/others-wishlists")
                for section_key in ("members", "managed_persons", "subgroups"):
                    for entry in others_for_alice.get(section_key, []):
                        for p in entry.get("presents", []):
                            if not p.get("claimed_by_id"):
                                st, _ = api_call(
                                    page_alice, "POST", f"/api/groups/{group_id}/presents/{p['id']}/claim"
                                )
                                assert st == 200

                page_alice.locator("#btn-refresh-group-status").click()
                page_alice.wait_for_selector("#status-all-clear-card")
                assert "All caught up" in page_alice.locator("#status-all-clear-card").inner_text()
                assert "Ready" in page_alice.locator("#badge-group-status").inner_text()
                record(
                    "9. All Caught Up state renders calm Forest Sage celebration & Ready tab badge",
                    True,
                    "0 missing actions, #status-all-clear-card visible",
                )

                # -----------------------------------------------------------
                # 10. Hard Rust Server Restart Persistence & Zero Console Errors
                # -----------------------------------------------------------
                _, before_restart = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                server.restart()
                page_alice.reload(wait_until="networkidle")
                open_tab(page_alice, "tab-group-status")
                _, after_restart = api_call(page_alice, "GET", f"/api/groups/{group_id}/status")
                assert before_restart == after_restart, "Group Status diverged across hard server restart!"

                for tr in trackers:
                    tr.assert_clean()

                record(
                    "10. Hard Rust Server Restart Persistence & Zero Browser Errors",
                    True,
                    "100% state parity across restart, 0 console/page/network errors",
                )

                ctx_alice.close()
                ctx_bob.close()
                ctx_carol.close()
                ctx_dave.close()
                browser.close()
        finally:
            server.stop()
            store.stop()
            oauth.stop()

    report = {
        "suite": "group_status_e2e",
        "total": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "scenarios": results,
        "audit": audit,
    }
    if os.environ.get("WRITE_E2E_REPORT") == "1":
        PROOFS_DIR.mkdir(parents=True, exist_ok=True)
        (PROOFS_DIR / "group_status_e2e_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def test_group_status() -> None:
    report = run_suite()
    assert report["failed"] == 0, f"Group Status E2E had failures: {report}"


def main() -> int:
    print("Running Group Status Playwright E2E Suite...")
    try:
        report = run_suite()
    except Exception:
        traceback.print_exc()
        return 1
    print(f"\nGroup Status E2E Result: {report['passed']}/{report['total']} PASSED")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
