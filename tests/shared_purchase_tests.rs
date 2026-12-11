//! Shared buying through the real HTTP router, group locks and JSON repositories.

use apresentforall::adapters::outbound::fs::storage::{atomic_write_json, read_json};
use apresentforall::build_app;
use apresentforall::config::AppConfig;
use apresentforall::domain::entities::{Group, MailEventKind, Present};
use apresentforall::domain::ids::UserId;
use apresentforall::domain::rules::select_mail_recipients_for_present_event;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const WISH: &str = "/api/groups/g/presents/p";
const BUYING: &str = "/api/groups/g/my-buying";
const WISHLIST: &str = "/api/groups/g/my-wishlist";
const BUDGET: &str = "/api/groups/g/my-budget";
const EXPORT: &str = "/api/compliance/export";

struct Circle {
    dir: TempDir,
    app: Router,
}

impl Circle {
    fn router(dir: &TempDir) -> Router {
        let config = AppConfig {
            data_dir: dir.path().to_owned(),
            ..AppConfig::from_lookup(|_| None)
        };
        build_app(&config).unwrap()
    }

    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let app = Self::router(&dir);
        let now = Utc::now();
        let save = |path: &str, record: Value| {
            atomic_write_json(&dir.path().join(path), &record).unwrap();
        };
        for user in ["Alice", "Bob", "Carol", "Dave", "Eve", "Outsider"] {
            save(
                &format!("users/{user}.json"),
                json!({
                    "id": user, "name": user, "email": format!("{user}@example.com"),
                    "google_sub": user, "created_at": now, "updated_at": now
                }),
            );
            save(
                &format!("sessions/{user}.json"),
                json!({
                    "id": user, "user_id": user, "created_at": now,
                    "expires_at": now + Duration::hours(1)
                }),
            );
        }
        save(
            "groups/g.json",
            json!({
                "id": "g", "name": "Holiday", "invite_code": "ABCDEFGH", "created_by": "Alice",
                "member_ids": ["Alice", "Bob", "Carol", "Dave", "Eve"], "created_at": now,
                "subgroups": [{"id": "family", "name": "Family", "created_by": "Alice", "created_at": now}],
                "member_subgroups": {"Alice": "family", "Eve": "family"}
            }),
        );
        // A pre-upgrade wish has neither shared purchase fields nor an explicit target.
        save(
            "presents/p.json",
            json!({
                "id": "p", "group_id": "g", "recipient_id": "Alice", "name": "Telescope",
                "description": "For stargazing", "url": "https://example.com/scope", "price_cents": 10001,
                "claimed_by": null, "claimed_at": null, "purchased": false,
                "created_at": now, "updated_at": now
            }),
        );
        Self { dir, app }
    }

    async fn request(
        &self,
        actor: &str,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("apfa_session={actor}"))
            .header(header::ORIGIN, "http://127.0.0.1:3000")
            .header("X-Requested-With", "XMLHttpRequest")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn get(&self, actor: &str, uri: &str) -> Value {
        let (status, response) = self.request(actor, Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::OK, "{actor} GET {uri}: {response}");
        response
    }

    async fn post(&self, actor: &str, action: &str) -> (StatusCode, Value) {
        self.request(actor, Method::POST, &format!("{WISH}/{action}"), None)
            .await
    }

    async fn act(&self, actor: &str, action: &str, expected: StatusCode) -> Value {
        let (status, response) = match action {
            "leave" => {
                self.request(actor, Method::DELETE, &format!("{WISH}/claim"), None)
                    .await
            }
            "buy" | "undo" => {
                self.request(
                    actor,
                    Method::POST,
                    &format!("{WISH}/purchase"),
                    Some(json!({"purchased": action == "buy"})),
                )
                .await
            }
            _ => self.post(actor, action).await,
        };
        assert_eq!(status, expected, "{actor} {action}: {response}");
        response
    }

    async fn edit(&self, target: Value, price: Option<u64>) -> Value {
        let (status, response) = self
            .request(
                "Alice",
                Method::PUT,
                WISH,
                Some(json!({
                    "name": "Telescope", "description": "For stargazing", "url": "https://example.com/scope",
                    "target": target, "price_cents": price
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response
    }
}

#[tokio::test]
async fn shared_purchase_survives_restart_and_charges_each_buyer_their_exact_share() {
    let mut circle = Circle::new();
    let start = circle
        .act(
            "Bob",
            "share?expected_target_kind=account_user&expected_target_id=Alice",
            StatusCode::OK,
        )
        .await;
    assert_eq!(start["present"]["shared_purchase"]["my_share_cents"], 10001);
    circle.act("Carol", "join", StatusCode::OK).await;
    let joined = circle.act("Dave", "join", StatusCode::OK).await;
    assert_eq!(joined["present"]["claimed_by_id"], "Bob");
    assert_eq!(joined["present"]["claimed_by_me"], true);
    let buyers = json!([
        {"id":"Bob", "name":"Bob", "share_cents":3334},
        {"id":"Carol", "name":"Carol", "share_cents":3334},
        {"id":"Dave", "name":"Dave", "share_cents":3333}
    ]);
    assert_eq!(joined["present"]["shared_purchase"]["buyers"], buyers);
    circle.app = Circle::router(&circle.dir);
    let results = circle
        .get("Dave", "/api/search?q=Telescope&status=claimed_by_me")
        .await;
    assert_eq!(results["results"][0]["entity_kind"], "buying");
    assert_eq!(results["results"][0]["claimed_by_me"], true);
    assert_eq!(
        circle.get("Dave", BUDGET).await["budget"]["total_purchased_cents"],
        0
    );
    circle.act("Carol", "buy", StatusCode::FORBIDDEN).await;
    circle.act("Bob", "buy", StatusCode::OK).await;
    circle.act("Dave", "undo", StatusCode::FORBIDDEN).await;
    circle.act("Eve", "join", StatusCode::CONFLICT).await;
    for (actor, share) in [("Bob", 3334), ("Carol", 3334), ("Dave", 3333)] {
        circle.act(actor, "leave", StatusCode::CONFLICT).await;
        let buying = circle.get(actor, BUYING).await;
        let item = &buying["presents"][0];
        assert_eq!(item["purchased"], true);
        assert_eq!(item["price_cents"], 10001);
        assert_eq!(item["shared_purchase"]["buyers"], buyers);
        assert_eq!(item["shared_purchase"]["is_lead"], actor == "Bob");
        assert_eq!(item["shared_purchase"]["my_share_cents"], share);
        let budget = &circle.get(actor, BUDGET).await["budget"];
        assert_eq!(budget["total_item_count"], 1);
        assert_eq!(budget["total_committed_cents"], share);
        assert_eq!(budget["total_purchased_cents"], share);
        assert_eq!(budget["subgroups"][0]["purchased_cents"], share);
        let claim = &circle.get(actor, EXPORT).await["my_claims"][0];
        assert_eq!(claim["id"], "p");
        assert_eq!(claim["price_cents"], share);
        assert!(claim.get("shared_purchase").is_none());
    }
    assert_eq!(circle.get("Eve", BUYING).await["presents"], json!([]));
    circle.act("Bob", "undo", StatusCode::OK).await;
    let left = circle.act("Bob", "leave", StatusCode::OK).await;
    assert_eq!(left["present"]["claimed_by_id"], "Carol");
    assert_eq!(left["present"]["claimed_by_me"], false);
    assert_eq!(
        circle.get("Bob", BUDGET).await["budget"]["total_item_count"],
        0
    );
    assert_eq!(
        circle.get("Carol", BUDGET).await["budget"]["total_committed_cents"],
        5001
    );
    circle.act("Dave", "leave", StatusCode::OK).await;
    circle.act("Carol", "buy", StatusCode::OK).await;
    circle.act("Carol", "undo", StatusCode::OK).await;
    let released = circle.act("Carol", "leave", StatusCode::OK).await;
    assert!(released["present"]["claimed_by_id"].is_null());
    assert!(released["present"].get("shared_purchase").is_none());
    circle.act("Eve", "claim", StatusCode::OK).await;
}

#[tokio::test]
async fn recipients_observe_identical_responses_before_and_after_shared_buying() {
    for recipient in ["Alice", "Eve"] {
        let circle = Circle::new();
        if recipient == "Eve" {
            circle
                .edit(json!({"kind":"subgroup", "id":"family"}), Some(10001))
                .await;
        }
        let wishlist = circle.get(recipient, WISHLIST).await;
        let search = circle.get(recipient, "/api/search?q=Telescope").await;
        let portable = circle.get("Alice", "/api/groups/g/export").await;
        assert_eq!(portable["presents"][0]["name"], "Telescope");
        let error = circle.act(recipient, "join", StatusCode::FORBIDDEN).await;
        assert_eq!(error["error"], "self_action_forbidden");
        for (actor, action) in [("Bob", "share"), ("Carol", "join"), ("Bob", "buy")] {
            circle.act(actor, action, StatusCode::OK).await;
            assert_eq!(circle.get(recipient, WISHLIST).await, wishlist);
            assert_eq!(
                circle.get(recipient, "/api/search?q=Telescope").await,
                search
            );
            for forbidden in ["share", "join", "leave", "buy"] {
                assert_eq!(
                    circle
                        .act(recipient, forbidden, StatusCode::FORBIDDEN)
                        .await,
                    error
                );
            }
        }
        assert_eq!(
            circle.get("Alice", "/api/groups/g/export").await["presents"],
            portable["presents"]
        );
        let export = circle.get(recipient, EXPORT).await;
        assert_eq!(export["my_claims"], json!([]));
        assert_eq!(export["my_wishes"][0]["id"], "p");
        for key in ["shared_purchase", "claimed_by_id", "purchased"] {
            assert!(export["my_wishes"][0].get(key).is_none());
        }
        if recipient == "Eve" {
            let assignment =
                json!({"target_kind":"account_user", "target_id":"Carol", "subgroup_id":"family"});
            for (actor, expected) in [
                ("Eve", StatusCode::FORBIDDEN),
                ("Carol", StatusCode::CONFLICT),
            ] {
                let (status, _) = circle
                    .request(
                        actor,
                        Method::PUT,
                        "/api/groups/g/subgroups/assign",
                        Some(assignment.clone()),
                    )
                    .await;
                assert_eq!(status, expected);
            }
        }
    }
}

#[tokio::test]
async fn solo_claims_remain_exclusive_and_members_must_opt_in_once() {
    let circle = Circle::new();
    for action in ["share", "join"] {
        circle.act("Outsider", action, StatusCode::FORBIDDEN).await;
        circle
            .act("Unknown", action, StatusCode::UNAUTHORIZED)
            .await;
    }
    circle.act("Carol", "join", StatusCode::CONFLICT).await;
    let solo = circle.act("Bob", "claim", StatusCode::OK).await;
    assert!(solo["present"].get("shared_purchase").is_none());
    for action in ["share", "join", "claim"] {
        circle.act("Carol", action, StatusCode::CONFLICT).await;
    }
    circle.act("Bob", "leave", StatusCode::OK).await;
    circle.act("Carol", "share", StatusCode::OK).await;
    circle.act("Carol", "join", StatusCode::CONFLICT).await;
    circle.act("Bob", "claim", StatusCode::CONFLICT).await;
    circle.act("Bob", "leave", StatusCode::FORBIDDEN).await;
}

#[tokio::test]
async fn edits_preserve_buyers_but_retargeting_clears_the_purchase_and_blocks_stale_cards() {
    let circle = Circle::new();
    circle.act("Bob", "share", StatusCode::OK).await;
    circle.act("Carol", "join", StatusCode::OK).await;
    circle.edit(Value::Null, None).await;
    for buyer in ["Bob", "Carol"] {
        let buying = circle.get(buyer, BUYING).await;
        assert_eq!(buying["presents"][0]["id"], "p");
        assert!(buying["presents"][0]["shared_purchase"]["my_share_cents"].is_null());
        assert_eq!(
            circle.get(buyer, BUDGET).await["budget"]["unpriced_item_count"],
            1
        );
    }
    circle.edit(Value::Null, Some(1)).await;
    assert_eq!(
        circle.get("Bob", BUDGET).await["budget"]["total_committed_cents"],
        1
    );
    assert_eq!(
        circle.get("Carol", BUDGET).await["budget"]["total_committed_cents"],
        0
    );
    circle.act("Bob", "buy", StatusCode::OK).await;
    let edited = circle
        .edit(json!({"kind":"account_user", "id":"Carol"}), Some(1))
        .await;
    assert!(edited["present"].get("shared_purchase").is_none());
    for buyer in ["Bob", "Carol"] {
        assert_eq!(circle.get(buyer, BUYING).await["presents"], json!([]));
    }
    let stale = "?expected_target_kind=account_user&expected_target_id=Alice";
    circle
        .act("Dave", &format!("share{stale}"), StatusCode::CONFLICT)
        .await;
    let fresh = circle.act("Bob", "share", StatusCode::OK).await;
    assert_eq!(fresh["present"]["purchased"], false);
    circle
        .act("Dave", &format!("join{stale}"), StatusCode::CONFLICT)
        .await;
    let joined = circle.act("Dave", "join", StatusCode::OK).await;
    assert_eq!(
        joined["present"]["shared_purchase"]["buyers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn concurrent_joins_preserve_distinct_buyers_and_reject_duplicate_requests() {
    let circle = Circle::new();
    circle.act("Bob", "share", StatusCode::OK).await;
    let (a, b, c) = tokio::join!(
        circle.post("Carol", "join"),
        circle.post("Dave", "join"),
        circle.post("Carol", "join")
    );
    let mut statuses = [a.0, c.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(b.0, StatusCode::OK);
    let list = circle.get("Bob", BUYING).await;
    let buyers = list["presents"][0]["shared_purchase"]["buyers"]
        .as_array()
        .unwrap();
    let mut ids: Vec<_> = buyers.iter().map(|b| b["id"].as_str().unwrap()).collect();
    ids.sort();
    assert_eq!(ids, ["Bob", "Carol", "Dave"]);
}

#[tokio::test]
async fn erasure_removes_only_the_departing_buyer_even_when_purchased() {
    let circle = Circle::new();
    circle.act("Bob", "share", StatusCode::OK).await;
    circle.act("Carol", "join", StatusCode::OK).await;
    circle.act("Dave", "join", StatusCode::OK).await;
    circle.act("Bob", "buy", StatusCode::OK).await;
    for (actor, lead, count) in [("Carol", "Bob", 2), ("Bob", "Dave", 1)] {
        let (status, response) = circle
            .request(
                actor,
                Method::DELETE,
                "/api/compliance/account",
                Some(json!({"confirm":"DELETE MY ACCOUNT"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["erased"]["claims_released"], 1);
        let buying = circle.get(lead, BUYING).await;
        let item = &buying["presents"][0];
        assert_eq!(item["purchased"], true);
        assert_eq!(item["shared_purchase"]["is_lead"], true);
        assert_eq!(
            item["shared_purchase"]["buyers"].as_array().unwrap().len(),
            count
        );
        assert!(!buying.to_string().contains(actor));
    }
}

#[tokio::test]
async fn edit_and_removal_alerts_select_all_eligible_buyers_and_nobody_else() {
    let circle = Circle::new();
    circle
        .edit(json!({"kind":"subgroup", "id":"family"}), None)
        .await;
    circle.act("Bob", "share", StatusCode::OK).await;
    circle.act("Carol", "join", StatusCode::OK).await;
    let group: Group = read_json(&circle.dir.path().join("groups/g.json"))
        .unwrap()
        .unwrap();
    let mut wish: Present = read_json(&circle.dir.path().join("presents/p.json"))
        .unwrap()
        .unwrap();
    // Even stale records must never send buyer-only mail to a recipient or departed member.
    wish.co_buyers
        .as_mut()
        .unwrap()
        .extend([UserId::new("Eve"), UserId::new("Outsider")]);
    let bob = UserId::new("Bob");
    let carol = UserId::new("Carol");
    for event in [
        MailEventKind::ClaimedWishEdited,
        MailEventKind::ClaimedWishRemoved,
    ] {
        let recipients =
            |actor: &UserId| select_mail_recipients_for_present_event(&group, &wish, actor, event);
        assert_eq!(
            recipients(&UserId::new("Alice")),
            [bob.clone(), carol.clone()]
        );
        assert_eq!(recipients(&bob), std::slice::from_ref(&carol));
        assert_eq!(recipients(&carol), std::slice::from_ref(&bob));
    }
}
