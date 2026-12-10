use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;
use tokio::sync::Barrier;

use std::collections::BTreeMap;

use apresentforall::adapters::outbound::fs::budget_repo::FileBudgetRepository;
use apresentforall::adapters::outbound::fs::consent_repo::FileConsentRepository;
use apresentforall::adapters::outbound::fs::group_lock::InMemoryGroupLock;
use apresentforall::adapters::outbound::fs::group_repo::FileGroupRepository;
use apresentforall::adapters::outbound::fs::present_repo::FilePresentRepository;
use apresentforall::adapters::outbound::fs::session_repo::FileSessionRepository;
use apresentforall::adapters::outbound::fs::storage::cleanup_stale_temp_files;
use apresentforall::adapters::outbound::fs::user_repo::FileUserRepository;
use apresentforall::adapters::outbound::system::{SystemClock, UuidIdGenerator};
use apresentforall::application::group_service::GroupService;
use apresentforall::application::ports::{
    BudgetRepository, Clock, ConsentRepository, GroupRepository, PresentRepository,
    SessionRepository, UserRepository,
};
use apresentforall::application::present_service::PresentService;
use apresentforall::domain::entities::{
    BudgetPlan, ConsentRecord, Group, ManagedPerson, OAuthUserProfile, Present, RecipientTarget,
    Session, SubgroupAssignmentTarget, User,
};
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{GroupId, PresentId, SessionId, SubgroupId, UserId};
use apresentforall::domain::rules::{
    CONSENT_TTL_DAYS, MAX_GROUPS_PER_USER, POLICY_VERSION, is_present_recipient,
};

fn make_user(id: &str, name: &str) -> User {
    let now = SystemClock.now();
    User {
        id: UserId::new(id),
        google_sub: format!("sub-{id}"),
        email: format!("{id}@example.com"),
        name: name.to_owned(),
        avatar_url: Some(format!("https://avatars.example.com/{id}.png")),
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

    let legacy_managed_person_json = r#"{
      "id": "mp_legacy",
      "name": "Grandma Rosa",
      "email": "rosa@example.com",
      "notes": "Loves gardening",
      "subgroup_id": null,
      "created_by": "usr_alice",
      "created_at": "2026-01-01T00:00:00Z"
    }"#;
    let person: ManagedPerson = serde_json::from_str(legacy_managed_person_json).unwrap();
    assert!(!person.is_minor);
    assert!(!person.guardian_confirmed);
    assert_eq!(person.email.as_deref(), Some("rosa@example.com"));
}

#[tokio::test]
async fn consent_repo_persists_atomically_reloads_deletes_and_sweeps_stale_temps() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();
    let alice = UserId::new("usr_alice");
    let now = SystemClock.now();

    {
        let repo = FileConsentRepository::new(&data_dir).unwrap();
        assert!(repo.find_by_user(&alice).await.unwrap().is_none());

        let record = ConsentRecord {
            user_id: Some(alice.clone()),
            policy_version: POLICY_VERSION.to_owned(),
            essential: true,
            preferences: true,
            external_media: false,
            gpc_honored: false,
            locale: "es".to_owned(),
            recorded_at: now,
        };
        repo.save(&record).await.unwrap();

        let consent_file = data_dir.join("consents").join("usr_alice.json");
        assert!(consent_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&consent_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // Reload from fresh repo + path traversal guard + delete_by_user
    {
        let repo = FileConsentRepository::new(&data_dir).unwrap();
        let loaded = repo
            .find_by_user(&alice)
            .await
            .unwrap()
            .expect("consent persisted");
        assert_eq!(loaded.locale, "es");
        assert!(loaded.essential);
        assert!(loaded.preferences);
        assert!(!loaded.external_media);

        assert!(
            repo.find_by_user(&UserId::new("../../etc/passwd"))
                .await
                .unwrap()
                .is_none()
        );

        assert_eq!(repo.delete_by_user(&alice).await.unwrap(), 1);
        assert_eq!(repo.delete_by_user(&alice).await.unwrap(), 0);
        assert!(repo.find_by_user(&alice).await.unwrap().is_none());
    }

    // Verify cleanup_stale_temp_files also cleans stale .tmp-* files in consents/
    let stale_tmp = data_dir.join("consents").join(".tmp-stale-consent.json");
    std::fs::write(&stale_tmp, "partial").unwrap();
    let old_mtime = SystemTime::now() - Duration::from_secs(3600);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let removed = cleanup_stale_temp_files(&data_dir, Duration::from_secs(600)).unwrap();
    assert_eq!(removed, 1);
    assert!(!stale_tmp.exists());
}

#[tokio::test]
async fn session_and_budget_and_present_erasure_primitives_work_cleanly() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();
    let now = SystemClock.now();
    let alice = UserId::new("usr_alice");
    let bob = UserId::new("usr_bob");

    // 1. SessionRepository::delete_by_user
    let session_repo = FileSessionRepository::new(&data_dir).unwrap();
    for (sid, uid) in [
        ("sess_a1", &alice),
        ("sess_a2", &alice),
        ("sess_b1", &bob),
    ] {
        session_repo
            .save(&Session {
                id: SessionId::new(sid),
                user_id: uid.clone(),
                created_at: now,
                expires_at: now + chrono::Duration::days(7),
            })
            .await
            .unwrap();
    }
    assert_eq!(session_repo.delete_by_user(&alice).await.unwrap(), 2);
    assert!(session_repo.find_by_id(&SessionId::new("sess_a1")).await.unwrap().is_none());
    assert!(session_repo.find_by_id(&SessionId::new("sess_a2")).await.unwrap().is_none());
    assert!(session_repo.find_by_id(&SessionId::new("sess_b1")).await.unwrap().is_some());

    // 2. BudgetRepository::list_by_user and delete_by_user across multiple groups
    let budget_repo = FileBudgetRepository::new(&data_dir).unwrap();
    let g1 = GroupId::new("grp_1");
    let g2 = GroupId::new("grp_2");
    for (gid, uid, cap) in [(&g1, &alice, 10_000), (&g2, &alice, 20_000), (&g1, &bob, 30_000)] {
        budget_repo
            .save(&BudgetPlan {
                group_id: gid.clone(),
                user_id: uid.clone(),
                total_budget_cents: Some(cap),
                subgroup_budgets: BTreeMap::new(),
                updated_at: now,
            })
            .await
            .unwrap();
    }
    let alice_budgets = budget_repo.list_by_user(&alice).await.unwrap();
    assert_eq!(alice_budgets.len(), 2);
    assert_eq!(budget_repo.delete_by_user(&alice).await.unwrap(), 2);
    assert!(budget_repo.list_by_user(&alice).await.unwrap().is_empty());
    assert_eq!(budget_repo.list_by_user(&bob).await.unwrap().len(), 1);

    // 3. PresentRepository::release_claims_by_user preserves updated_at
    let present_repo = FilePresentRepository::new(&data_dir).unwrap();
    let original_updated = now - chrono::Duration::hours(5);
    let claimed_by_alice = Present {
        id: PresentId::new("prs_claimed_alice"),
        group_id: g1.clone(),
        recipient_id: bob.clone(),
        recipient_target: Some(RecipientTarget::AccountUser(bob.clone())),
        created_by: Some(bob.clone()),
        name: "Board Game".to_owned(),
        description: "Strategy game".to_owned(),
        url: "https://shop.example.com/game".to_owned(),
        image_url: None,
        price_cents: Some(4_500),
        claimed_by: Some(alice.clone()),
        claimed_at: Some(now),
        purchased: true,
        created_at: original_updated,
        updated_at: original_updated,
    };
    let claimed_by_bob = Present {
        id: PresentId::new("prs_claimed_bob"),
        group_id: g1.clone(),
        recipient_id: alice.clone(),
        recipient_target: Some(RecipientTarget::AccountUser(alice.clone())),
        created_by: Some(alice.clone()),
        name: "Tea Kettle".to_owned(),
        description: "Gooseneck kettle".to_owned(),
        url: "https://shop.example.com/kettle".to_owned(),
        image_url: None,
        price_cents: Some(6_000),
        claimed_by: Some(bob.clone()),
        claimed_at: Some(now),
        purchased: false,
        created_at: original_updated,
        updated_at: original_updated,
    };
    present_repo.create(&claimed_by_alice).await.unwrap();
    present_repo.create(&claimed_by_bob).await.unwrap();

    let released = present_repo.release_claims_by_user(&g1, &alice).await.unwrap();
    assert_eq!(released, 1);

    let after_alice_claim = present_repo
        .find_by_id(&claimed_by_alice.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_alice_claim.claimed_by, None);
    assert_eq!(after_alice_claim.claimed_at, None);
    assert!(!after_alice_claim.purchased);
    assert_eq!(
        after_alice_claim.updated_at, original_updated,
        "releasing a claim MUST NOT alter updated_at"
    );

    let after_bob_claim = present_repo
        .find_by_id(&claimed_by_bob.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_bob_claim.claimed_by.as_ref(), Some(&bob));
}

#[tokio::test]
async fn consent_prune_expired_and_session_list_and_creator_scrub_work_cleanly() {
    let temp = TempDir::new().unwrap();
    let data_dir = temp.path().to_path_buf();
    let now = SystemClock.now();
    let alice = UserId::new("usr_alice");
    let bob = UserId::new("usr_bob");
    let carol = UserId::new("usr_carol");

    // 1. ConsentRepository::prune_expired honors 180-day CNIL TTL and skips corrupt files
    let consent_repo = FileConsentRepository::new(&data_dir).unwrap();
    let fresh = ConsentRecord {
        user_id: Some(alice.clone()),
        policy_version: POLICY_VERSION.to_owned(),
        essential: true,
        preferences: true,
        external_media: false,
        gpc_honored: false,
        locale: "en".to_owned(),
        recorded_at: now - chrono::Duration::days(10),
    };
    let expired_exact = ConsentRecord {
        user_id: Some(bob.clone()),
        recorded_at: now - chrono::Duration::days(CONSENT_TTL_DAYS),
        ..fresh.clone()
    };
    let expired_old = ConsentRecord {
        user_id: Some(carol.clone()),
        recorded_at: now - chrono::Duration::days(CONSENT_TTL_DAYS + 30),
        ..fresh.clone()
    };
    consent_repo.save(&fresh).await.unwrap();
    consent_repo.save(&expired_exact).await.unwrap();
    consent_repo.save(&expired_old).await.unwrap();
    std::fs::write(data_dir.join("consents").join("corrupt.json"), "{bad").unwrap();

    let pruned = consent_repo
        .prune_expired(now, CONSENT_TTL_DAYS)
        .await
        .unwrap();
    assert_eq!(pruned, 2);
    assert!(consent_repo.find_by_user(&alice).await.unwrap().is_some());
    assert!(consent_repo.find_by_user(&bob).await.unwrap().is_none());
    assert!(consent_repo.find_by_user(&carol).await.unwrap().is_none());

    // 2. SessionRepository::list_by_user returns only target user's sessions sorted newest first
    let session_repo = FileSessionRepository::new(&data_dir).unwrap();
    session_repo
        .save(&Session {
            id: SessionId::new("sess_a_old"),
            user_id: alice.clone(),
            created_at: now - chrono::Duration::hours(2),
            expires_at: now + chrono::Duration::days(14),
        })
        .await
        .unwrap();
    session_repo
        .save(&Session {
            id: SessionId::new("sess_a_new"),
            user_id: alice.clone(),
            created_at: now - chrono::Duration::minutes(5),
            expires_at: now + chrono::Duration::days(14),
        })
        .await
        .unwrap();
    session_repo
        .save(&Session {
            id: SessionId::new("sess_bob"),
            user_id: bob.clone(),
            created_at: now,
            expires_at: now + chrono::Duration::days(14),
        })
        .await
        .unwrap();
    let alice_sessions = session_repo.list_by_user(&alice).await.unwrap();
    assert_eq!(alice_sessions.len(), 2);
    assert_eq!(alice_sessions[0].id.as_str(), "sess_a_new");
    assert_eq!(alice_sessions[1].id.as_str(), "sess_a_old");

    // 3. PresentRepository::scrub_creator_in_group preserves updated_at & scrubs placeholder recipient_id
    let present_repo = FilePresentRepository::new(&data_dir).unwrap();
    let gid = GroupId::new("grp_scrub");
    let orig_updated = now - chrono::Duration::hours(3);
    let sg_present = Present {
        id: PresentId::new("prs_sg_1"),
        group_id: gid.clone(),
        recipient_id: alice.clone(),
        recipient_target: Some(RecipientTarget::Subgroup(SubgroupId::new("sg_1"))),
        created_by: Some(alice.clone()),
        name: "Shared Blender".to_owned(),
        description: "Kitchen blender".to_owned(),
        url: "https://shop.example.com/blender".to_owned(),
        image_url: None,
        price_cents: Some(8_000),
        claimed_by: None,
        claimed_at: None,
        purchased: false,
        created_at: orig_updated,
        updated_at: orig_updated,
    };
    present_repo.create(&sg_present).await.unwrap();

    let scrubbed = present_repo
        .scrub_creator_in_group(&gid, &alice)
        .await
        .unwrap();
    assert_eq!(scrubbed, 1);
    let after = present_repo
        .find_by_id(&sg_present.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.created_by, None);
    assert_ne!(after.recipient_id, alice);
    assert_eq!(after.updated_at, orig_updated);

    // 4. PresentRepository::delete_by_group + BudgetRepository::delete_by_group
    let budget_repo = FileBudgetRepository::new(&data_dir).unwrap();
    budget_repo
        .save(&BudgetPlan {
            group_id: gid.clone(),
            user_id: alice.clone(),
            total_budget_cents: Some(15_000),
            subgroup_budgets: BTreeMap::new(),
            updated_at: now,
        })
        .await
        .unwrap();
    assert_eq!(present_repo.delete_by_group(&gid).await.unwrap(), 1);
    assert_eq!(budget_repo.delete_by_group(&gid).await.unwrap(), 1);
    assert!(present_repo.list_by_group(&gid).await.unwrap().is_empty());
    assert!(budget_repo.list_by_user(&alice).await.unwrap().is_empty());
}
