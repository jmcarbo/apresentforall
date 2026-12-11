use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;
use tokio::sync::Barrier;

use std::collections::BTreeMap;

use apresentforall::adapters::outbound::fs::budget_repo::FileBudgetRepository;
use apresentforall::adapters::outbound::fs::group_lock::InMemoryGroupLock;
use apresentforall::adapters::outbound::fs::group_repo::FileGroupRepository;
use apresentforall::adapters::outbound::fs::present_repo::FilePresentRepository;
use apresentforall::adapters::outbound::fs::session_repo::FileSessionRepository;
use apresentforall::adapters::outbound::fs::storage::cleanup_stale_temp_files;
use apresentforall::adapters::outbound::fs::user_repo::FileUserRepository;
use apresentforall::adapters::outbound::system::{SystemClock, UuidIdGenerator};
use apresentforall::application::group_service::GroupService;
use apresentforall::application::ports::{
    BudgetRepository, Clock, GroupRepository, PresentRepository, SessionRepository, UserRepository,
};
use apresentforall::application::present_service::PresentService;
use apresentforall::domain::entities::{
    BudgetPlan, Group, OAuthUserProfile, Present, RecipientTarget, Session,
    SubgroupAssignmentTarget, User,
};
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{GroupId, PresentId, SessionId, SubgroupId, UserId};
use apresentforall::domain::rules::{MAX_GROUPS_PER_USER, is_present_recipient};

fn make_user(id: &str, name: &str) -> User {
    let now = SystemClock.now();
    User {
        id: UserId::new(id),
        google_sub: format!("sub-{id}"),
        email: format!("{id}@example.com"),
        name: name.to_owned(),
        avatar_url: Some(format!("https://avatars.example.com/{id}.png")),
        custom_avatar_id: None,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn plain_file_storage_persists_human_readable_json_and_reloads_across_restarts() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();

    // First "process" writes entities
    {
        let user_repo = Arc::new(FileUserRepository::new(&data_dir).unwrap());
        let group_repo = Arc::new(FileGroupRepository::new(&data_dir).unwrap());
        let present_repo = Arc::new(FilePresentRepository::new(&data_dir).unwrap());
        let budget_repo = Arc::new(FileBudgetRepository::new(&data_dir).unwrap());
        let session_repo = Arc::new(FileSessionRepository::new(&data_dir).unwrap());
        let group_lock = Arc::new(InMemoryGroupLock::new());
        let id_gen = Arc::new(UuidIdGenerator);
        let clock = Arc::new(SystemClock);

        let alice = make_user("usr_alice", "Alice");
        user_repo.save(&alice).await.unwrap();

        let session = Session {
            id: SessionId::new("sess_abc123"),
            user_id: alice.id.clone(),
            created_at: clock.now(),
            expires_at: clock.now() + chrono::Duration::days(7),
        };
        session_repo.save(&session).await.unwrap();

        let group_svc = GroupService::new(
            group_repo.clone(),
            present_repo.clone(),
            budget_repo,
            user_repo.clone(),
            group_lock.clone(),
            id_gen.clone(),
            clock.clone(),
        );
        let group = group_svc
            .create_group(
                &alice.id,
                "Holiday Exchange",
                Some("Secret gifts for winter 2026"),
                Some("USD"),
            )
            .await
            .unwrap();
        assert_eq!(group.description, "Secret gifts for winter 2026");
        assert_eq!(group.currency, "USD");

        let present_svc = PresentService::new(
            group_repo,
            present_repo,
            user_repo,
            group_lock,
            id_gen,
            clock,
        );
        let present = present_svc
            .add_present(
                &alice.id,
                &group.id,
                "Ceramic Mug",
                "Handmade stoneware mug",
                "https://shop.example.com/mug",
                None,
                Some(2_495),
                None,
            )
            .await
            .unwrap();
        assert_eq!(present.price_cents, Some(2_495));

        // Verify plain-file layout and pretty-printed human-readable JSON with no leftover temp files
        let user_file = data_dir.join("users").join("usr_alice.json");
        let group_file = data_dir.join("groups").join(format!("{}.json", group.id));
        let present_file = data_dir
            .join("presents")
            .join(format!("{}.json", present.id));
        let session_file = data_dir.join("sessions").join("sess_abc123.json");

        for path in [&user_file, &group_file, &present_file, &session_file] {
            assert!(path.exists(), "expected file at {}", path.display());
            let content = std::fs::read_to_string(path).unwrap();
            assert!(
                content.contains('\n') && content.contains("  \""),
                "expected pretty-printed JSON in {}",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "expected 0600 on {}", path.display());
            }
        }

        for sub in ["users", "groups", "presents", "sessions"] {
            let sub_path = data_dir.join(sub);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&sub_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "expected 0700 on {}", sub_path.display());
            }
            for entry in std::fs::read_dir(&sub_path).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(!name.starts_with(".tmp-"), "found leftover temp file {name}");
            }
        }
    }

    // Second "process" opens fresh repositories from the same DATA_DIR
    {
        let user_repo = FileUserRepository::new(&data_dir).unwrap();
        let group_repo = FileGroupRepository::new(&data_dir).unwrap();
        let present_repo = FilePresentRepository::new(&data_dir).unwrap();
        let session_repo = FileSessionRepository::new(&data_dir).unwrap();

        let alice = user_repo
            .find_by_google_sub("sub-usr_alice")
            .await
            .unwrap()
            .expect("alice reloaded");
        assert_eq!(alice.name, "Alice");

        let session = session_repo
            .find_by_id(&SessionId::new("sess_abc123"))
            .await
            .unwrap()
            .expect("session reloaded");
        assert_eq!(session.user_id, alice.id);

        let groups = group_repo.list_for_user(&alice.id).await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Holiday Exchange");
        assert_eq!(groups[0].description, "Secret gifts for winter 2026");

        let presents = present_repo.list_by_group(&groups[0].id).await.unwrap();
        assert_eq!(presents.len(), 1);
        assert_eq!(presents[0].name, "Ceramic Mug");

        // Path traversal guard check
        assert!(
            user_repo
                .find_by_id(&UserId::new("../../etc/passwd"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            group_repo
                .find_by_id(&GroupId::new("../users/usr_alice"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            present_repo
                .find_by_id(&PresentId::new("../users/usr_alice"))
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn concurrent_double_claim_race_allows_exactly_one_winner_out_of_20_tasks() {
    let temp = TempDir::new().unwrap();
    let user_repo = Arc::new(FileUserRepository::new(temp.path()).unwrap());
    let group_repo = Arc::new(FileGroupRepository::new(temp.path()).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(temp.path()).unwrap());
    let budget_repo = Arc::new(FileBudgetRepository::new(temp.path()).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let group_svc = GroupService::new(
        group_repo.clone(),
        present_repo.clone(),
        budget_repo,
        user_repo.clone(),
        group_lock.clone(),
        id_gen.clone(),
        clock.clone(),
    );
    let present_svc = Arc::new(PresentService::new(
        group_repo.clone(),
        present_repo.clone(),
        user_repo.clone(),
        group_lock,
        id_gen,
        clock,
    ));

    // Create recipient Alice + group
    let alice = make_user("usr_alice", "Alice");
    user_repo.save(&alice).await.unwrap();
    let group = group_svc
        .create_group(&alice.id, "Big Family", None, None)
        .await
        .unwrap();

    // Add 20 buyers to the group
    let mut buyers = Vec::new();
    for i in 0..20 {
        let buyer = make_user(&format!("usr_buyer_{i:02}"), &format!("Buyer {i:02}"));
        user_repo.save(&buyer).await.unwrap();
        group_svc
            .join_group(&buyer.id, group.invite_code.as_str())
            .await
            .unwrap();
        buyers.push(buyer);
    }

    // Alice adds one hot-demand present
    let present = present_svc
        .add_present(
            &alice.id,
            &group.id,
            "Limited Edition Vinyl",
            "Signed pressing",
            "https://vinyl.example.com/signed",
            None,
            Some(4_500),
            None,
        )
        .await
        .unwrap();

    // Synchronize all 20 buyers to hammer `claim_present` simultaneously
    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::with_capacity(20);
    for buyer in buyers {
        let svc = present_svc.clone();
        let gid = group.id.clone();
        let pid = present.id.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let res = svc.claim_present(&buyer.id, &gid, &pid).await;
            (buyer.id, res)
        }));
    }

    let mut winners = Vec::new();
    let mut already_claimed_count = 0usize;
    for handle in handles {
        let (buyer_id, result) = handle.await.unwrap();
        match result {
            Ok(view) => {
                assert_eq!(view.claimed_by_id.as_ref(), Some(&buyer_id));
                assert!(view.claimed_by_me);
                winners.push(buyer_id);
            }
            Err(DomainError::AlreadyClaimed) => {
                already_claimed_count += 1;
            }
            Err(other) => panic!("unexpected error during concurrent claim: {other:?}"),
        }
    }

    assert_eq!(winners.len(), 1, "exactly one buyer must win the race");
    assert_eq!(already_claimed_count, 19, "19 buyers must get AlreadyClaimed");

    // Confirm on-disk state matches the single winner
    let persisted = present_repo
        .find_by_id(&present.id)
        .await
        .unwrap()
        .expect("present exists on disk");
    assert_eq!(persisted.claimed_by.as_ref(), Some(&winners[0]));
}

#[tokio::test]
async fn concurrent_upsert_by_google_sub_never_creates_duplicate_users() {
    let temp = TempDir::new().unwrap();
    let user_repo = Arc::new(FileUserRepository::new(temp.path()).unwrap());
    let barrier = Arc::new(Barrier::new(10));
    let now = SystemClock.now();

    let mut handles = Vec::with_capacity(10);
    for i in 0..10 {
        let repo = user_repo.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let profile = OAuthUserProfile {
                google_sub: "sub-concurrent-user".to_owned(),
                email: "same@example.com".to_owned(),
                name: format!("User Attempt {i}"),
                avatar_url: None,
            };
            repo.upsert_by_google_sub(&profile, UserId::new(format!("usr_race_{i}")), now)
                .await
                .unwrap()
        }));
    }

    let mut ids = std::collections::HashSet::new();
    for handle in handles {
        let user = handle.await.unwrap();
        ids.insert(user.id);
    }

    assert_eq!(ids.len(), 1, "all concurrent upserts must resolve to a single UserId");

    let user_files: Vec<_> = std::fs::read_dir(temp.path().join("users"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .collect();
    assert_eq!(user_files.len(), 1, "exactly one user file must exist on disk");
}

#[tokio::test]
async fn session_repo_prune_expired_removes_expired_and_keeps_active_sessions() {
    let temp = TempDir::new().unwrap();
    let session_repo = FileSessionRepository::new(temp.path()).unwrap();
    let now = SystemClock.now();

    let expired_old = Session {
        id: SessionId::new("sess_expired_old"),
        user_id: UserId::new("usr_alice"),
        created_at: now - chrono::Duration::days(20),
        expires_at: now - chrono::Duration::days(6),
    };
    let expired_exact = Session {
        id: SessionId::new("sess_expired_exact"),
        user_id: UserId::new("usr_bob"),
        created_at: now - chrono::Duration::days(14),
        expires_at: now,
    };
    let active = Session {
        id: SessionId::new("sess_active"),
        user_id: UserId::new("usr_carol"),
        created_at: now - chrono::Duration::hours(1),
        expires_at: now + chrono::Duration::days(13),
    };

    session_repo.save(&expired_old).await.unwrap();
    session_repo.save(&expired_exact).await.unwrap();
    session_repo.save(&active).await.unwrap();

    // Drop a corrupt JSON file into sessions/ to verify prune logs & skips without crashing
    let corrupt_path = temp.path().join("sessions").join("corrupt.json");
    std::fs::write(&corrupt_path, "{not valid json").unwrap();

    let pruned = session_repo.prune_expired(now).await.unwrap();
    assert_eq!(pruned, 2);

    assert!(
        session_repo
            .find_by_id(&expired_old.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        session_repo
            .find_by_id(&expired_exact.id)
            .await
            .unwrap()
            .is_none()
    );
    let kept = session_repo
        .find_by_id(&active.id)
        .await
        .unwrap()
        .expect("active session must be preserved");
    assert_eq!(kept.user_id, active.user_id);
    assert!(corrupt_path.exists(), "unreadable file should not crash prune");
}

#[test]
fn cleanup_stale_temp_files_removes_only_old_tmp_files() {
    let temp = TempDir::new().unwrap();
    let users_dir = temp.path().join("users");
    let presents_dir = temp.path().join("presents");
    std::fs::create_dir_all(&users_dir).unwrap();
    std::fs::create_dir_all(&presents_dir).unwrap();

    // Real entity JSON files (must NEVER be deleted even if old)
    let real_user = users_dir.join("usr_alice.json");
    std::fs::write(&real_user, "{\"id\":\"usr_alice\"}\n").unwrap();
    let old_mtime = SystemTime::now() - Duration::from_secs(3600);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&real_user)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // Stale crash temp files (older than 10 min -> MUST be removed)
    let stale_user_tmp = users_dir.join(".tmp-stale-user.json");
    std::fs::write(&stale_user_tmp, "partial").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_user_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let stale_present_tmp = presents_dir.join(".tmp-stale-present.json");
    std::fs::write(&stale_present_tmp, "partial").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_present_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    // Fresh in-flight temp file (must be kept)
    let fresh_tmp = presents_dir.join(".tmp-fresh-inflight.json");
    std::fs::write(&fresh_tmp, "in progress").unwrap();

    let removed = cleanup_stale_temp_files(temp.path(), Duration::from_secs(600)).unwrap();
    assert_eq!(removed, 2);

    assert!(!stale_user_tmp.exists(), "stale user temp file must be deleted");
    assert!(
        !stale_present_tmp.exists(),
        "stale present temp file must be deleted"
    );
    assert!(fresh_tmp.exists(), "fresh temp file must be preserved");
    assert!(real_user.exists(), "normal entity JSON file must be preserved");
}

#[tokio::test]
async fn group_service_enforces_max_groups_per_user_guardrail() {
    let temp = TempDir::new().unwrap();
    let user_repo = Arc::new(FileUserRepository::new(temp.path()).unwrap());
    let group_repo = Arc::new(FileGroupRepository::new(temp.path()).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(temp.path()).unwrap());
    let budget_repo = Arc::new(FileBudgetRepository::new(temp.path()).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let alice = make_user("usr_alice", "Alice");
    user_repo.save(&alice).await.unwrap();

    let group_svc = GroupService::new(
        group_repo,
        present_repo,
        budget_repo,
        user_repo,
        group_lock,
        id_gen,
        clock,
    );

    for i in 0..MAX_GROUPS_PER_USER {
        group_svc
            .create_group(&alice.id, &format!("Group {i}"), None, None)
            .await
            .unwrap();
    }

    let overflow = group_svc
        .create_group(&alice.id, "Group Overflow", None, None)
        .await;
    assert!(
        matches!(overflow, Err(DomainError::ValidationError(_))),
        "expected ValidationError when exceeding MAX_GROUPS_PER_USER, got {overflow:?}"
    );
}

#[tokio::test]
async fn budget_repo_persists_atomically_reloads_and_sweeps_stale_temps() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();
    let gid = GroupId::new("grp_holiday");
    let uid = UserId::new("usr_carol");
    let sg_kids = SubgroupId::new("sg_kids");
    let sg_keep = SubgroupId::new("sg_keep");

    {
        let repo = FileBudgetRepository::new(&data_dir).unwrap();
        assert!(repo.find(&gid, &uid).await.unwrap().is_none());

        let mut subgroup_budgets = BTreeMap::new();
        subgroup_budgets.insert(sg_kids.clone(), 15_000);
        subgroup_budgets.insert(sg_keep.clone(), 8_000);
        let plan = BudgetPlan {
            group_id: gid.clone(),
            user_id: uid.clone(),
            total_budget_cents: Some(40_000),
            subgroup_budgets,
            updated_at: SystemClock.now(),
        };
        repo.save(&plan).await.unwrap();

        let budget_file = data_dir
            .join("budgets")
            .join("grp_holiday")
            .join("usr_carol.json");
        assert!(budget_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&budget_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // Reload in fresh repository instance + path traversal checks + remove_subgroup_key
    {
        let repo = FileBudgetRepository::new(&data_dir).unwrap();
        let reloaded = repo.find(&gid, &uid).await.unwrap().expect("budget exists");
        assert_eq!(reloaded.total_budget_cents, Some(40_000));
        assert_eq!(reloaded.subgroup_budgets.get(&sg_kids), Some(&15_000));
        assert_eq!(reloaded.subgroup_budgets.get(&sg_keep), Some(&8_000));

        assert!(
            repo.find(&GroupId::new("../users"), &uid)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.find(&gid, &UserId::new("../../etc/passwd"))
                .await
                .unwrap()
                .is_none()
        );

        let updated = repo.remove_subgroup_key(&gid, &sg_kids).await.unwrap();
        assert_eq!(updated, 1);
        let after = repo.find(&gid, &uid).await.unwrap().expect("budget exists");
        assert!(!after.subgroup_budgets.contains_key(&sg_kids));
        assert_eq!(after.subgroup_budgets.get(&sg_keep), Some(&8_000));
    }

    // Verify cleanup_stale_temp_files also cleans nested stale .tmp-* files in budgets/<group_id>/
    let stale_budget_tmp = data_dir
        .join("budgets")
        .join("grp_holiday")
        .join(".tmp-stale-budget.json");
    std::fs::write(&stale_budget_tmp, "partial").unwrap();
    let old_mtime = SystemTime::now() - Duration::from_secs(3600);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_budget_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let removed = cleanup_stale_temp_files(&data_dir, Duration::from_secs(600)).unwrap();
    assert_eq!(removed, 1);
    assert!(!stale_budget_tmp.exists());
}

#[tokio::test]
async fn concurrent_assign_to_subgroup_and_claim_present_never_violate_anti_self_claim_invariant() {
    let temp = TempDir::new().unwrap();
    let user_repo = Arc::new(FileUserRepository::new(temp.path()).unwrap());
    let group_repo = Arc::new(FileGroupRepository::new(temp.path()).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(temp.path()).unwrap());
    let budget_repo = Arc::new(FileBudgetRepository::new(temp.path()).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let group_svc = Arc::new(GroupService::new(
        group_repo.clone(),
        present_repo.clone(),
        budget_repo,
        user_repo.clone(),
        group_lock.clone(),
        id_gen.clone(),
        clock.clone(),
    ));
    let present_svc = Arc::new(PresentService::new(
        group_repo.clone(),
        present_repo.clone(),
        user_repo.clone(),
        group_lock,
        id_gen,
        clock,
    ));

    let alice = make_user("usr_alice", "Alice");
    let bob = make_user("usr_bob", "Bob");
    user_repo.save(&alice).await.unwrap();
    user_repo.save(&bob).await.unwrap();

    let group = group_svc
        .create_group(&alice.id, "Race Test Circle", None, None)
        .await
        .unwrap();
    group_svc
        .join_group(&bob.id, group.invite_code.as_str())
        .await
        .unwrap();

    let with_sg = group_svc
        .create_subgroup(&alice.id, &group.id, "Alice Household", None)
        .await
        .unwrap();
    let sg_id = with_sg.subgroups[0].id.clone();

    // Alice joins the subgroup; Bob stays outside initially
    group_svc
        .assign_to_subgroup(
            &alice.id,
            &group.id,
            SubgroupAssignmentTarget::AccountUser(alice.id.clone()),
            Some(&sg_id),
        )
        .await
        .unwrap();

    // Run 25 concurrent race iterations between Bob claiming the subgroup gift
    // and Bob self-assigning into that same subgroup!
    for i in 0..25 {
        let present = present_svc
            .add_present(
                &alice.id,
                &group.id,
                &format!("Shared Gift {i}"),
                "Household item",
                "https://shop.example.com/item",
                None,
                Some(5_000),
                Some(RecipientTarget::Subgroup(sg_id.clone())),
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));

        let b1 = barrier.clone();
        let p_svc = present_svc.clone();
        let gid1 = group.id.clone();
        let pid = present.id.clone();
        let bob1 = bob.id.clone();
        let claim_task = tokio::spawn(async move {
            b1.wait().await;
            p_svc.claim_present(&bob1, &gid1, &pid).await
        });

        let b2 = barrier.clone();
        let g_svc = group_svc.clone();
        let gid2 = group.id.clone();
        let sg2 = sg_id.clone();
        let bob2 = bob.id.clone();
        let assign_task = tokio::spawn(async move {
            b2.wait().await;
            g_svc
                .assign_to_subgroup(
                    &bob2,
                    &gid2,
                    SubgroupAssignmentTarget::AccountUser(bob2.clone()),
                    Some(&sg2),
                )
                .await
        });

        let claim_res = claim_task.await.unwrap();
        let assign_res = assign_task.await.unwrap();

        match (&claim_res, &assign_res) {
            (Ok(_), Err(DomainError::Conflict(_))) => {
                // Claim won; assign was cleanly blocked with 409 Conflict
            }
            (Err(DomainError::SelfActionForbidden), Ok(_)) => {
                // Assign won; claim was cleanly blocked with 403 SelfActionForbidden
            }
            other => panic!(
                "INVARIANT BREACH on iteration {i}: expected mutually exclusive outcome, got {other:?}"
            ),
        }

        // Verify persisted state NEVER violates `claimed_by == Some(u) => !is_present_recipient(p, u, group)`
        let persisted_group = group_repo.find_by_id(&group.id).await.unwrap().unwrap();
        let persisted_present = present_repo.find_by_id(&present.id).await.unwrap().unwrap();
        if let Some(ref claimer) = persisted_present.claimed_by {
            assert!(
                !is_present_recipient(&persisted_present, claimer, &persisted_group),
                "VIOLATION: claimer {claimer} is also a recipient of {}",
                persisted_present.id
            );
        }

        // Reset Bob's membership & claim before next iteration
        if claim_res.is_ok() {
            present_svc
                .unclaim_present(&bob.id, &group.id, &present.id)
                .await
                .unwrap();
        }
        if assign_res.is_ok() {
            group_svc
                .assign_to_subgroup(
                    &bob.id,
                    &group.id,
                    SubgroupAssignmentTarget::AccountUser(bob.id.clone()),
                    None,
                )
                .await
                .unwrap();
        }
    }
}

#[test]
fn legacy_group_and_present_json_deserialize_with_backward_compatible_defaults() {
    let legacy_group_json = r#"{
      "id": "grp_legacy",
      "name": "Legacy Circle",
      "invite_code": "GIFT-OLD1-OLD2",
      "created_by": "usr_alice",
      "member_ids": ["usr_alice", "usr_bob"],
      "created_at": "2026-01-01T00:00:00Z"
    }"#;
    let group: Group = serde_json::from_str(legacy_group_json).unwrap();
    assert_eq!(group.currency, "EUR");
    assert!(group.description.is_empty());
    assert!(group.admin_ids.is_empty());
    assert!(group.pending_members.is_empty());
    assert!(group.admin_reveal_own_claims.is_empty());
    assert!(group.is_creator(&UserId::new("usr_alice")));
    assert!(group.is_admin(&UserId::new("usr_alice")));
    assert!(!group.can_reveal_own_claims(&UserId::new("usr_alice")));
    assert!(!group.is_admin(&UserId::new("usr_bob")));
    assert!(group.subgroups.is_empty());
    assert!(group.managed_persons.is_empty());
    assert!(group.member_subgroups.is_empty());
    assert!(group.member_contact_emails.is_empty());

    let legacy_present_json = r#"{
      "id": "prs_legacy",
      "group_id": "grp_legacy",
      "recipient_id": "usr_alice",
      "name": "Old Coffee Pot",
      "description": "Classic moka pot",
      "url": "https://example.com/moka",
      "image_url": null,
      "claimed_by": null,
      "claimed_at": null,
      "purchased": false,
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": "2026-01-01T00:00:00Z"
    }"#;
    let present: Present = serde_json::from_str(legacy_present_json).unwrap();
    assert_eq!(present.price_cents, None);
    assert_eq!(present.created_by, None);
    assert_eq!(present.recipient_target, None);
    assert_eq!(
        present.effective_target(),
        RecipientTarget::AccountUser(UserId::new("usr_alice"))
    );
}

#[tokio::test]
async fn delete_group_wipes_all_group_files_and_preserves_other_groups() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();

    let user_repo = Arc::new(FileUserRepository::new(&data_dir).unwrap());
    let group_repo = Arc::new(FileGroupRepository::new(&data_dir).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(&data_dir).unwrap());
    let budget_repo = Arc::new(FileBudgetRepository::new(&data_dir).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let group_svc = GroupService::new(
        group_repo.clone(),
        present_repo.clone(),
        budget_repo.clone(),
        user_repo.clone(),
        group_lock.clone(),
        id_gen.clone(),
        clock.clone(),
    );
    let present_svc = PresentService::new(
        group_repo.clone(),
        present_repo.clone(),
        user_repo.clone(),
        group_lock,
        id_gen,
        clock.clone(),
    );

    let alice = make_user("usr_alice", "Alice");
    let bob = make_user("usr_bob", "Bob");
    user_repo.save(&alice).await.unwrap();
    user_repo.save(&bob).await.unwrap();

    // Create Group 1 (to be deleted) and Group 2 (must remain 100% untouched)
    let g1 = group_svc
        .create_group(&alice.id, "Circle One", Some("First"), Some("EUR"))
        .await
        .unwrap();
    assert!(g1.is_creator);
    assert_eq!(g1.creator_name, "Alice");

    let g1_bob = group_svc
        .join_group(&bob.id, g1.invite_code.as_str())
        .await
        .unwrap();
    assert!(!g1_bob.is_creator);
    assert_eq!(g1_bob.creator_name, "Alice");

    let g1 = group_svc
        .create_subgroup(&alice.id, &g1.id, "Household A", None)
        .await
        .unwrap();
    let sg1_id = g1.subgroups[0].id.clone();
    let g1 = group_svc
        .add_managed_person(
            &alice.id,
            &g1.id,
            "Kid Leo",
            None,
            None,
            Some(&sg1_id),
            true,
            true,
        )
        .await
        .unwrap();
    let mp1_id = g1.managed_persons[0].id.clone();

    let p1_a = present_svc
        .add_present(
            &alice.id,
            &g1.id,
            "Book A",
            "Desc A",
            "https://shop.example.com/a",
            None,
            Some(2_000),
            None,
        )
        .await
        .unwrap();
    let p1_mp = present_svc
        .add_present(
            &alice.id,
            &g1.id,
            "Toy Train",
            "Wooden set",
            "https://shop.example.com/train",
            None,
            Some(3_500),
            Some(RecipientTarget::ManagedPerson(mp1_id)),
        )
        .await
        .unwrap();
    let p1_sg = present_svc
        .add_present(
            &bob.id,
            &g1.id,
            "Board Game",
            "Family edition",
            "https://shop.example.com/game",
            None,
            Some(4_500),
            Some(RecipientTarget::Subgroup(sg1_id.clone())),
        )
        .await
        .unwrap();

    // Save two budget files in Group 1
    for uid in [&alice.id, &bob.id] {
        let mut sg_budgets = BTreeMap::new();
        sg_budgets.insert(sg1_id.clone(), 10_000);
        budget_repo
            .save(&BudgetPlan {
                group_id: g1.id.clone(),
                user_id: uid.clone(),
                total_budget_cents: Some(25_000),
                subgroup_budgets: sg_budgets,
                updated_at: clock.now(),
            })
            .await
            .unwrap();
    }

    // Create Group 2 + present + budget
    let g2 = group_svc
        .create_group(&alice.id, "Circle Two", Some("Keep me"), Some("USD"))
        .await
        .unwrap();
    let p2 = present_svc
        .add_present(
            &alice.id,
            &g2.id,
            "Camera Lens",
            "50mm prime",
            "https://shop.example.com/lens",
            None,
            Some(29_900),
            None,
        )
        .await
        .unwrap();
    budget_repo
        .save(&BudgetPlan {
            group_id: g2.id.clone(),
            user_id: alice.id.clone(),
            total_budget_cents: Some(50_000),
            subgroup_budgets: BTreeMap::new(),
            updated_at: clock.now(),
        })
        .await
        .unwrap();

    // Verify Group 1 files exist before deletion
    let g1_file = data_dir.join("groups").join(format!("{}.json", g1.id));
    let g1_budget_dir = data_dir.join("budgets").join(g1.id.as_str());
    assert!(g1_file.exists());
    assert!(g1_budget_dir.exists());
    for pid in [&p1_a.id, &p1_mp.id, &p1_sg.id] {
        assert!(data_dir.join("presents").join(format!("{pid}.json")).exists());
    }

    // Delete Group 1
    let result = group_svc
        .delete_group(&alice.id, &g1.id, "Circle One")
        .await
        .unwrap();
    assert_eq!(result.group_id, g1.id);
    assert_eq!(result.group_name, "Circle One");
    assert_eq!(result.deleted_presents, 3);
    assert_eq!(result.deleted_budgets, 2);
    assert_eq!(result.deleted_subgroups, 1);
    assert_eq!(result.deleted_managed_persons, 1);

    // Group 1 files and budget directory MUST all be gone from disk
    assert!(!g1_file.exists(), "deleted group file must not exist");
    assert!(
        !g1_budget_dir.exists(),
        "empty deleted group budget directory must be removed"
    );
    for pid in [&p1_a.id, &p1_mp.id, &p1_sg.id] {
        let p_path = data_dir.join("presents").join(format!("{pid}.json"));
        assert!(!p_path.exists(), "deleted present file {pid} must not exist");
    }
    assert!(group_repo.find_by_id(&g1.id).await.unwrap().is_none());
    assert!(present_repo.list_by_group(&g1.id).await.unwrap().is_empty());
    assert!(budget_repo.find(&g1.id, &alice.id).await.unwrap().is_none());

    // Group 2 files MUST remain 100% intact!
    let g2_file = data_dir.join("groups").join(format!("{}.json", g2.id));
    let p2_file = data_dir.join("presents").join(format!("{}.json", p2.id));
    let g2_budget_file = data_dir
        .join("budgets")
        .join(g2.id.as_str())
        .join(format!("{}.json", alice.id));
    assert!(g2_file.exists(), "Group 2 file must remain intact");
    assert!(p2_file.exists(), "Group 2 present must remain intact");
    assert!(g2_budget_file.exists(), "Group 2 budget must remain intact");

    assert!(group_repo.find_by_id(&g2.id).await.unwrap().is_some());
    assert_eq!(present_repo.list_by_group(&g2.id).await.unwrap().len(), 1);
    assert_eq!(
        budget_repo
            .find(&g2.id, &alice.id)
            .await
            .unwrap()
            .unwrap()
            .total_budget_cents,
        Some(50_000)
    );
}

#[tokio::test]
async fn concurrent_delete_group_vs_claim_present_and_double_delete_leave_zero_orphans() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();

    let user_repo = Arc::new(FileUserRepository::new(&data_dir).unwrap());
    let group_repo = Arc::new(FileGroupRepository::new(&data_dir).unwrap());
    let present_repo = Arc::new(FilePresentRepository::new(&data_dir).unwrap());
    let budget_repo = Arc::new(FileBudgetRepository::new(&data_dir).unwrap());
    let group_lock = Arc::new(InMemoryGroupLock::new());
    let id_gen = Arc::new(UuidIdGenerator);
    let clock = Arc::new(SystemClock);

    let group_svc = Arc::new(GroupService::new(
        group_repo.clone(),
        present_repo.clone(),
        budget_repo.clone(),
        user_repo.clone(),
        group_lock.clone(),
        id_gen.clone(),
        clock.clone(),
    ));
    let present_svc = Arc::new(PresentService::new(
        group_repo.clone(),
        present_repo.clone(),
        user_repo.clone(),
        group_lock,
        id_gen,
        clock,
    ));

    let alice = make_user("usr_alice", "Alice");
    let bob = make_user("usr_bob", "Bob");
    user_repo.save(&alice).await.unwrap();
    user_repo.save(&bob).await.unwrap();

    // 1. Race delete_group vs claim_present across 20 iterations under GroupLock
    for i in 0..20 {
        let name = format!("Race Delete Circle {i}");
        let group = group_svc
            .create_group(&alice.id, &name, None, None)
            .await
            .unwrap();
        group_svc
            .join_group(&bob.id, group.invite_code.as_str())
            .await
            .unwrap();

        let present = present_svc
            .add_present(
                &alice.id,
                &group.id,
                "Race Present",
                "Hot gift",
                "https://shop.example.com/race",
                None,
                Some(2_500),
                None,
            )
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));

        let b1 = barrier.clone();
        let g_svc = group_svc.clone();
        let gid1 = group.id.clone();
        let alice_id = alice.id.clone();
        let confirm = name.clone();
        let delete_task = tokio::spawn(async move {
            b1.wait().await;
            g_svc.delete_group(&alice_id, &gid1, &confirm).await
        });

        let b2 = barrier.clone();
        let p_svc = present_svc.clone();
        let gid2 = group.id.clone();
        let pid = present.id.clone();
        let bob_id = bob.id.clone();
        let claim_task = tokio::spawn(async move {
            b2.wait().await;
            p_svc.claim_present(&bob_id, &gid2, &pid).await
        });

        let del_res = delete_task.await.unwrap();
        let claim_res = claim_task.await.unwrap();

        let del_view = del_res.expect("delete_group must succeed");
        assert_eq!(del_view.deleted_presents, 1);

        match claim_res {
            Ok(_) | Err(DomainError::NotFound) => {}
            other => panic!("unexpected claim outcome on iteration {i}: {other:?}"),
        }

        // CRITICAL: ZERO orphaned group or present files after the race!
        assert!(
            !data_dir
                .join("groups")
                .join(format!("{}.json", group.id))
                .exists(),
            "orphaned group file on iteration {i}"
        );
        assert!(
            !data_dir
                .join("presents")
                .join(format!("{}.json", present.id))
                .exists(),
            "orphaned present file on iteration {i}"
        );
        assert!(
            present_repo.list_by_group(&group.id).await.unwrap().is_empty(),
            "present repo still returned presents for deleted group on iteration {i}"
        );
    }

    // 2. Concurrent double-delete: exactly 1 succeeds, 1 gets NotFound
    let double_group = group_svc
        .create_group(&alice.id, "Double Delete Circle", None, None)
        .await
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let b = barrier.clone();
        let g_svc = group_svc.clone();
        let gid = double_group.id.clone();
        let alice_id = alice.id.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            g_svc
                .delete_group(&alice_id, &gid, "Double Delete Circle")
                .await
        }));
    }

    let r1 = handles.pop().unwrap().await.unwrap();
    let r2 = handles.pop().unwrap().await.unwrap();
    match (r1, r2) {
        (Ok(_), Err(DomainError::NotFound)) | (Err(DomainError::NotFound), Ok(_)) => {}
        other => panic!("expected exactly one Ok and one NotFound on double delete, got {other:?}"),
    }
}
