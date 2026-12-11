//! Machine-checked exhaustive finite-state formal verification suite for
//! modifying "Who is this wish for?" (`RecipientTarget`) during `edit_present`.
//!
//! Executes directly against the REAL production Rust domain rules and HTTP DTOs
//! across a symmetry-complete finite universe (zero sampling, zero randomness):
//!
//!   - Theorem 1: Global Well-Formedness Preservation (`wf_present`), Anti-Self-Claim,
//!     Post-Edit Manageability Totality, Error Atomicity & Multi-Step Trace Closure
//!   - Theorem 2: Strong Surprise-Shield Non-Interference (Including Cross-Boundary Anti-Laundering,
//!     Group Status & Delete-Preview Non-Interference, Zero Claim Wire Keys)
//!   - Theorem 3: Error & Status Oracle Resistance (Claim/Purchase Invariance of `Result`)
//!   - Theorem 4: Authorization, Cross-Group Containment, Creator Provenance Preservation &
//!     Anti-Enumeration Check Ordering
//!   - Theorem 5: Claim Conservation (Omitted/Same/Legacy Target), Unconditional Reset on Retarget &
//!     Idempotence
//!   - Theorem 6: Mail Surprise-Shield Non-Leakage & Reassignment Email Copy / XSS Soundness
//!   - Theorem 7: Budget & Group Status Exact Partition Invariants After Retargeting
//!   - Theorem 8: DTO Target Parsing Soundness (Nested, Flat, Ambiguous, Partial, Invalid)

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Duration, TimeZone, Utc};

use apresentforall::adapters::inbound::http::dto::{
    PresentTargetRequest, RecipientPresentDto, UpsertPresentRequest,
};
use apresentforall::domain::entities::{
    BudgetPlan, Group, MailEventKind, MailPreferences, ManagedPerson, Present, RecipientTarget,
    Subgroup, User, ValidatedPresentInput,
};
use apresentforall::domain::errors::DomainError;
use apresentforall::domain::ids::{
    GroupId, InviteCode, ManagedPersonId, PresentId, SubgroupId, UserId,
};
use apresentforall::domain::mail_templates::render_claimed_wish_edited_email;
use apresentforall::domain::rules::{
    apply_claim, apply_edit_present, apply_mark_purchased, can_manage_present,
    compute_budget_summary, compute_delete_group_preview, compute_group_status,
    is_present_authored_by, is_present_recipient, project_for_group_member, project_for_recipient,
    project_for_recipient_wishlist, select_mail_recipients_for_present_event,
    should_deliver_auto_mail, validate_present_input,
};
use apresentforall::domain::views::CoordinationVisibility;

struct FormalUniverse {
    group: Group,
    users_map: HashMap<UserId, User>,
    u_creator: UserId,
    u_admin: UserId,
    u_member1: UserId,
    u_member2: UserId,
    u_outsider: UserId,
    sg1: SubgroupId,
    sg2: SubgroupId,
    sg_missing: SubgroupId,
    mp1: ManagedPersonId,
    mp2: ManagedPersonId,
    mp_missing: ManagedPersonId,
    t0: DateTime<Utc>,
    t1: DateTime<Utc>,
}

impl FormalUniverse {
    fn build(reveal_creator: bool, reveal_admin: bool) -> Self {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        let t1 = t0 + Duration::minutes(15);

        let u_creator = UserId::new("u_creator");
        let u_admin = UserId::new("u_admin");
        let u_member1 = UserId::new("u_member1");
        let u_member2 = UserId::new("u_member2");
        let u_outsider = UserId::new("u_outsider");

        let sg1 = SubgroupId::new("sg_rivera");
        let sg2 = SubgroupId::new("sg_patel");
        let sg_missing = SubgroupId::new("sg_foreign");

        let mp1 = ManagedPersonId::new("mp_leo");
        let mp2 = ManagedPersonId::new("mp_mia");
        let mp_missing = ManagedPersonId::new("mp_foreign");

        let admin_ids = vec![u_creator.clone(), u_admin.clone()];

        let mut admin_reveal_own_claims = BTreeSet::new();
        if reveal_creator {
            admin_reveal_own_claims.insert(u_creator.clone());
        }
        if reveal_admin {
            admin_reveal_own_claims.insert(u_admin.clone());
        }

        let mut member_subgroups = BTreeMap::new();
        member_subgroups.insert(u_creator.clone(), sg1.clone());
        member_subgroups.insert(u_member1.clone(), sg1.clone());
        member_subgroups.insert(u_admin.clone(), sg2.clone());

        let group = Group {
            id: GroupId::new("grp_formal"),
            name: "Formal Winter Circle".to_owned(),
            description: "Exhaustive model checking circle".to_owned(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("FORMAL-2026"),
            created_by: u_creator.clone(),
            member_ids: vec![
                u_creator.clone(),
                u_admin.clone(),
                u_member1.clone(),
                u_member2.clone(),
            ],
            admin_ids,
            admin_reveal_own_claims,
            subgroups: vec![
                Subgroup {
                    id: sg1.clone(),
                    name: "Rivera Family".to_owned(),
                    description: String::new(),
                    avatar_id: None,
                    created_by: u_creator.clone(),
                    created_at: t0,
                },
                Subgroup {
                    id: sg2.clone(),
                    name: "Patel Family".to_owned(),
                    description: String::new(),
                    avatar_id: None,
                    created_by: u_admin.clone(),
                    created_at: t0,
                },
            ],
            managed_persons: vec![
                ManagedPerson {
                    id: mp1.clone(),
                    name: "Leo Rivera".to_owned(),
                    email: None,
                    notes: String::new(),
                    subgroup_id: Some(sg1.clone()),
                    is_minor: true,
                    parental_consent_attested: true,
                    avatar_id: None,
                    created_by: u_creator.clone(),
                    created_at: t0,
                },
                ManagedPerson {
                    id: mp2.clone(),
                    name: "Mia".to_owned(),
                    email: None,
                    notes: String::new(),
                    subgroup_id: None,
                    is_minor: false,
                    parental_consent_attested: false,
                    avatar_id: None,
                    created_by: u_member2.clone(),
                    created_at: t0,
                },
            ],
            pending_members: Vec::new(),
            member_subgroups,
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: t0,
        };

        let mut users_map = HashMap::new();
        for (uid, name, email) in [
            (&u_creator, "Alice Creator", "alice@example.com"),
            (&u_admin, "Bob Admin", "bob@example.com"),
            (&u_member1, "Carol Spouse", "carol@example.com"),
            (&u_member2, "Dave Solo", "dave@example.com"),
            (&u_outsider, "Eve Outsider", "eve@example.com"),
        ] {
            users_map.insert(
                uid.clone(),
                User {
                    id: uid.clone(),
                    google_sub: format!("sub-{}", uid.as_str()),
                    email: email.to_owned(),
                    name: name.to_owned(),
                    avatar_url: None,
                    custom_avatar_id: None,
                    created_at: t0,
                    updated_at: t0,
                },
            );
        }

        Self {
            group,
            users_map,
            u_creator,
            u_admin,
            u_member1,
            u_member2,
            u_outsider,
            sg1,
            sg2,
            sg_missing,
            mp1,
            mp2,
            mp_missing,
            t0,
            t1,
        }
    }

    fn all_actors(&self) -> Vec<UserId> {
        vec![
            self.u_creator.clone(),
            self.u_admin.clone(),
            self.u_member1.clone(),
            self.u_member2.clone(),
            self.u_outsider.clone(),
        ]
    }

    fn in_group_members(&self) -> Vec<UserId> {
        self.group.member_ids.clone()
    }

    /// All canonical initial target configurations, including legacy `recipient_target: None`.
    fn initial_target_configs(&self) -> Vec<(UserId, Option<RecipientTarget>)> {
        vec![
            // Legacy AccountUser with recipient_target = None
            (self.u_creator.clone(), None),
            (self.u_member1.clone(), None),
            // Modern AccountUser targets
            (
                self.u_creator.clone(),
                Some(RecipientTarget::AccountUser(self.u_creator.clone())),
            ),
            (
                self.u_admin.clone(),
                Some(RecipientTarget::AccountUser(self.u_admin.clone())),
            ),
            (
                self.u_member1.clone(),
                Some(RecipientTarget::AccountUser(self.u_member1.clone())),
            ),
            (
                self.u_member2.clone(),
                Some(RecipientTarget::AccountUser(self.u_member2.clone())),
            ),
            // ManagedPerson targets
            (
                self.u_creator.clone(),
                Some(RecipientTarget::ManagedPerson(self.mp1.clone())),
            ),
            (
                self.u_member2.clone(),
                Some(RecipientTarget::ManagedPerson(self.mp2.clone())),
            ),
            // Subgroup targets
            (
                self.u_creator.clone(),
                Some(RecipientTarget::Subgroup(self.sg1.clone())),
            ),
            (
                self.u_admin.clone(),
                Some(RecipientTarget::Subgroup(self.sg2.clone())),
            ),
        ]
    }

    fn initial_creators(&self) -> Vec<Option<UserId>> {
        vec![
            None,
            Some(self.u_creator.clone()),
            Some(self.u_member1.clone()),
        ]
    }

    /// All requested target inputs (omitted + all valid + all missing/foreign).
    fn requested_targets(&self) -> Vec<Option<RecipientTarget>> {
        vec![
            None,
            Some(RecipientTarget::AccountUser(self.u_creator.clone())),
            Some(RecipientTarget::AccountUser(self.u_admin.clone())),
            Some(RecipientTarget::AccountUser(self.u_member1.clone())),
            Some(RecipientTarget::AccountUser(self.u_member2.clone())),
            Some(RecipientTarget::AccountUser(self.u_outsider.clone())),
            Some(RecipientTarget::ManagedPerson(self.mp1.clone())),
            Some(RecipientTarget::ManagedPerson(self.mp2.clone())),
            Some(RecipientTarget::ManagedPerson(self.mp_missing.clone())),
            Some(RecipientTarget::Subgroup(self.sg1.clone())),
            Some(RecipientTarget::Subgroup(self.sg2.clone())),
            Some(RecipientTarget::Subgroup(self.sg_missing.clone())),
        ]
    }

    fn base_present(
        &self,
        recipient_id: UserId,
        recipient_target: Option<RecipientTarget>,
        created_by: Option<UserId>,
    ) -> Present {
        Present {
            id: PresentId::new("pres_formal_1"),
            group_id: self.group.id.clone(),
            recipient_id,
            recipient_target,
            created_by,
            name: "Ceramic Pour-Over Kettle".to_owned(),
            description: "Matte cream, 800ml".to_owned(),
            url: "https://shop.example.com/kettle".to_owned(),
            image_url: None,
            price_cents: Some(6_800),
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: self.t0,
            updated_at: self.t0,
        }
    }

    /// Enumerates EVERY well-formed `(claimed_by, claimed_at, purchased)` state for `base`.
    fn all_wf_claim_variants(&self, base: &Present) -> Vec<Present> {
        let mut variants = vec![base.clone()];
        for member in self.in_group_members() {
            if !is_present_recipient(base, &member, &self.group) {
                let mut claimed = base.clone();
                claimed.claimed_by = Some(member.clone());
                claimed.claimed_at = Some(self.t0 + Duration::minutes(5));
                claimed.purchased = false;
                variants.push(claimed.clone());

                claimed.purchased = true;
                variants.push(claimed);
            }
        }
        variants
    }

    fn edit_input(&self) -> ValidatedPresentInput {
        validate_present_input(
            "Ceramic Kettle Pro",
            "Matte cream, updated notes",
            "https://shop.example.com/kettle-pro",
            None,
            Some(7_500),
        )
        .expect("valid edit input")
    }

    fn resolve_target_name(&self, present: &Present) -> String {
        match present.effective_target() {
            RecipientTarget::AccountUser(uid) => self
                .users_map
                .get(&uid)
                .map(|u| u.name.clone())
                .unwrap_or_else(|| "Unknown".to_owned()),
            RecipientTarget::ManagedPerson(mp_id) => self
                .group
                .find_managed_person(&mp_id)
                .map(|mp| mp.name.clone())
                .unwrap_or_else(|| "Unknown".to_owned()),
            RecipientTarget::Subgroup(sg_id) => self
                .group
                .find_subgroup(&sg_id)
                .map(|sg| sg.name.clone())
                .unwrap_or_else(|| "Unknown".to_owned()),
        }
    }
}

/// Global Well-Formedness Predicate `wf_present(p, g)` matching Verus `wf_state`.
fn assert_wf_present(present: &Present, group: &Group) {
    assert_eq!(present.group_id, group.id, "present must belong to group");
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => {
            assert!(
                group.is_member(&uid),
                "AccountUser target must be a group member"
            );
            assert_eq!(
                present.recipient_id, uid,
                "AccountUser recipient_id must match effective_target (GDPR Art. 17 invariant)"
            );
        }
        RecipientTarget::ManagedPerson(mp_id) => {
            assert!(
                group.find_managed_person(&mp_id).is_some(),
                "ManagedPerson target must exist in group"
            );
            assert!(
                group.is_member(&present.recipient_id),
                "placeholder recipient_id must remain a valid group member"
            );
        }
        RecipientTarget::Subgroup(sg_id) => {
            assert!(
                group.find_subgroup(&sg_id).is_some(),
                "Subgroup target must exist in group"
            );
            assert!(
                group.is_member(&present.recipient_id),
                "placeholder recipient_id must remain a valid group member"
            );
        }
    }
    assert_eq!(
        present.claimed_by.is_some(),
        present.claimed_at.is_some(),
        "claimed_by and claimed_at must be synchronized"
    );
    if present.purchased {
        assert!(
            present.claimed_by.is_some(),
            "purchased present must have an active claimer"
        );
    }
    if let Some(ref claimer) = present.claimed_by {
        assert!(
            group.is_member(claimer),
            "claimer must be a member of group"
        );
        assert!(
            !is_present_recipient(present, claimer, group),
            "ANTI-SELF-CLAIM INVARIANT VIOLATED: claimer {} is a recipient of {:?}",
            claimer,
            present.effective_target()
        );
    }
}

#[test]
fn theorem_1_exhaustive_wf_anti_self_claim_manageability_totality_and_trace_closure() {
    let u = FormalUniverse::build(false, false);
    let mut transitions_checked = 0usize;
    let mut ok_transitions = 0usize;

    for (recip_id, recip_target) in u.initial_target_configs() {
        for creator in u.initial_creators() {
            let base = u.base_present(recip_id.clone(), recip_target.clone(), creator);
            assert_wf_present(&base, &u.group);

            for before in u.all_wf_claim_variants(&base) {
                assert_wf_present(&before, &u.group);

                for actor in u.all_actors() {
                    for req_target in u.requested_targets() {
                        let mut after = before.clone();
                        let res = apply_edit_present(
                            &mut after,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            req_target.clone(),
                            u.t1,
                        );
                        transitions_checked += 1;

                        match res {
                            Ok(()) => {
                                ok_transitions += 1;
                                // 1a. Global well-formedness & anti-self-claim
                                assert_wf_present(&after, &u.group);

                                // 1b. Post-edit manageability totality: actor NEVER locks themselves out
                                assert!(
                                    can_manage_present(&after, &actor, &u.group),
                                    "Post-edit manageability violated for actor={actor} moving {:?} -> {:?}",
                                    before.effective_target(),
                                    after.effective_target()
                                );

                                // 1c. Blind response projection ALWAYS succeeds post-commit
                                let target_name = u.resolve_target_name(&after);
                                let view =
                                    project_for_recipient(&after, &actor, &u.group, target_name)
                                        .expect("project_for_recipient must never fail post-commit");
                                assert_eq!(view.claimed_by_id, None);
                                assert_eq!(view.claimed_by_name, None);
                                assert_eq!(view.purchased, None);
                            }
                            Err(_) => {
                                // 1d. Strict atomicity: failed edits NEVER partially mutate state
                                assert_eq!(
                                    after, before,
                                    "Failed edit mutated present state for actor={actor}, req={req_target:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // Multi-step trace closure: Edit(retarget) -> Claim -> MarkPurchased -> Edit(retarget) -> Claim
    let mut p = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::AccountUser(u.u_creator.clone())),
        Some(u.u_creator.clone()),
    );
    apply_claim(&mut p, &u.u_admin, &u.group, u.t0 + Duration::minutes(1)).unwrap();
    apply_mark_purchased(&mut p, &u.u_admin, &u.group, true).unwrap();
    assert_wf_present(&p, &u.group);

    // Retarget onto the claimer (u_admin) -> releases claim cleanly, never violates anti-self-claim
    apply_edit_present(
        &mut p,
        &u.u_creator,
        &u.group,
        u.edit_input(),
        Some(RecipientTarget::AccountUser(u.u_admin.clone())),
        u.t1,
    )
    .unwrap();
    assert_wf_present(&p, &u.group);
    assert_eq!(p.claimed_by, None);
    assert!(!p.purchased);

    // u_admin is now recipient -> cannot claim own wish (SelfActionForbidden)
    assert_eq!(
        apply_claim(&mut p, &u.u_admin, &u.group, u.t1 + Duration::minutes(1)),
        Err(DomainError::SelfActionForbidden)
    );
    // u_member2 CAN claim it now
    apply_claim(&mut p, &u.u_member2, &u.group, u.t1 + Duration::minutes(2)).unwrap();
    assert_wf_present(&p, &u.group);

    // Move to ManagedPerson(mp1) -> clears u_member2's claim; u_admin can claim again
    apply_edit_present(
        &mut p,
        &u.u_admin,
        &u.group,
        u.edit_input(),
        Some(RecipientTarget::ManagedPerson(u.mp1.clone())),
        u.t1 + Duration::minutes(3),
    )
    .unwrap();
    assert_wf_present(&p, &u.group);
    apply_claim(&mut p, &u.u_admin, &u.group, u.t1 + Duration::minutes(4)).unwrap();
    assert_wf_present(&p, &u.group);

    assert!(
        transitions_checked >= 10_000 && ok_transitions >= 1_000,
        "Expected exhaustive coverage, checked {transitions_checked} ({ok_transitions} ok)"
    );
}

#[test]
fn theorem_2_strong_surprise_shield_non_interference_and_anti_laundering() {
    for (reveal_creator, reveal_admin) in [(false, false), (true, false), (false, true)] {
        let u = FormalUniverse::build(reveal_creator, reveal_admin);

        for (recip_id, recip_target) in u.initial_target_configs() {
            for creator in u.initial_creators() {
                let base_unclaimed =
                    u.base_present(recip_id.clone(), recip_target.clone(), creator);
                let claim_variants = u.all_wf_claim_variants(&base_unclaimed);

                for actor in u.in_group_members() {
                    for req_target in u.requested_targets() {
                        let mut after_unclaimed = base_unclaimed.clone();
                        let res_unclaimed = apply_edit_present(
                            &mut after_unclaimed,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            req_target.clone(),
                            u.t1,
                        );

                        for claimed_variant in &claim_variants[1..] {
                            let mut after_claimed = claimed_variant.clone();
                            let res_claimed = apply_edit_present(
                                &mut after_claimed,
                                &actor,
                                &u.group,
                                u.edit_input(),
                                req_target.clone(),
                                u.t1,
                            );

                            // 2a. Identical Result across unclaimed vs claimed vs purchased
                            assert_eq!(res_unclaimed, res_claimed);
                            if res_unclaimed.is_err() {
                                continue;
                            }

                            // 2b. Edit response DTO is byte-for-byte identical AND omits all claim keys
                            let name_u = u.resolve_target_name(&after_unclaimed);
                            let name_c = u.resolve_target_name(&after_claimed);
                            let dto_u = RecipientPresentDto::from(
                                project_for_recipient(&after_unclaimed, &actor, &u.group, name_u)
                                    .unwrap(),
                            );
                            let dto_c = RecipientPresentDto::from(
                                project_for_recipient(&after_claimed, &actor, &u.group, name_c)
                                    .unwrap(),
                            );
                            let json_u = serde_json::to_value(&dto_u).unwrap();
                            let json_c = serde_json::to_value(&dto_c).unwrap();
                            assert_eq!(json_u, json_c, "Edit response DTO leaked claim state!");
                            for forbidden in [
                                "claimed_by",
                                "claimed_by_id",
                                "claimed_by_name",
                                "claimed_by_me",
                                "claimed_at",
                                "purchased",
                            ] {
                                assert!(
                                    json_c.get(forbidden).is_none(),
                                    "Forbidden claim key '{forbidden}' present in edit response!"
                                );
                            }

                            // 2c. For EVERY viewer who was a recipient BEFORE the edit
                            // (including hidden admins, revealed admins, and subgroup co-members):
                            // Include 4 background eligible wishes on `mp2` (1 claimed, 3 unclaimed)
                            // so `non_viewer_claimed_pool >= 3` for EVERY viewer and
                            // `compute_group_status` enters `CoordinationVisibility::Aggregated`.
                            let mut bg_wishes = Vec::with_capacity(5);
                            for idx in 0..4 {
                                let mut bg = u.base_present(
                                    u.u_member2.clone(),
                                    Some(RecipientTarget::ManagedPerson(u.mp2.clone())),
                                    Some(u.u_member2.clone()),
                                );
                                bg.id = PresentId::new(format!("pres_bg_{idx}"));
                                if idx == 0 {
                                    bg.claimed_by = Some(u.u_member2.clone());
                                    bg.claimed_at = Some(u.t0);
                                }
                                bg_wishes.push(bg);
                            }

                            let mut status_list_u = bg_wishes.clone();
                            status_list_u.push(after_unclaimed.clone());
                            let mut status_list_c = bg_wishes;
                            status_list_c.push(after_claimed.clone());

                            let target_changed =
                                base_unclaimed.effective_target() != after_claimed.effective_target();

                            for viewer in u.in_group_members() {
                                let was_recipient =
                                    is_present_recipient(&base_unclaimed, &viewer, &u.group);
                                if !was_recipient {
                                    continue;
                                }

                                let is_now_recipient =
                                    is_present_recipient(&after_claimed, &viewer, &u.group);

                                if is_now_recipient {
                                    let w_u = project_for_recipient_wishlist(
                                        &after_unclaimed,
                                        &viewer,
                                        &u.group,
                                        u.resolve_target_name(&after_unclaimed),
                                        &u.users_map,
                                    )
                                    .unwrap();
                                    let w_c = project_for_recipient_wishlist(
                                        &after_claimed,
                                        &viewer,
                                        &u.group,
                                        u.resolve_target_name(&after_claimed),
                                        &u.users_map,
                                    )
                                    .unwrap();
                                    if !u.group.can_reveal_own_claims(&viewer) || target_changed {
                                        // Shielded viewer OR claim was cleared by retargeting -> byte-identical
                                        assert_eq!(w_u, w_c);
                                    } else {
                                        // Revealed admin on unchanged target sees the active claim
                                        assert_eq!(w_c.claimed_by_id, claimed_variant.claimed_by);
                                        assert_eq!(w_c.purchased, Some(claimed_variant.purchased));
                                    }
                                } else {
                                    // CROSS-BOUNDARY ANTI-LAUNDERING PROOF (holds UNCONDITIONALLY,
                                    // even for revealed admins):
                                    let g_u = project_for_group_member(
                                        &after_unclaimed,
                                        &viewer,
                                        &u.group,
                                        u.resolve_target_name(&after_unclaimed),
                                        None,
                                        &u.users_map,
                                    )
                                    .unwrap();
                                    let g_c = project_for_group_member(
                                        &after_claimed,
                                        &viewer,
                                        &u.group,
                                        u.resolve_target_name(&after_claimed),
                                        None,
                                        &u.users_map,
                                    )
                                    .unwrap();
                                    assert_eq!(
                                        g_u, g_c,
                                        "SURPRISE SHIELD LAUNDERING LEAK: viewer={viewer} saw claim after retarget!"
                                    );
                                    assert_eq!(g_c.claimed_by_id, None);
                                    assert!(!g_c.purchased);
                                }

                                // 2d. Group Status is UNCONDITIONALLY identical in Aggregated mode
                                // for every former recipient (even revealed admins!)
                                let st_u = compute_group_status(
                                    &u.group,
                                    &viewer,
                                    &u.users_map,
                                    &status_list_u,
                                )
                                .unwrap();
                                let st_c = compute_group_status(
                                    &u.group,
                                    &viewer,
                                    &u.users_map,
                                    &status_list_c,
                                )
                                .unwrap();
                                assert_eq!(
                                    st_u.coordination.visibility,
                                    CoordinationVisibility::Aggregated,
                                    "Expected Aggregated coordination visibility with 3+ eligible wishes"
                                );
                                assert_eq!(st_u, st_c, "Group Status leaked claim via retarget!");

                                // 2e. Delete Group Preview is UNCONDITIONALLY identical for creator
                                if viewer == u.u_creator {
                                    let del_u = compute_delete_group_preview(
                                        &u.group,
                                        &viewer,
                                        &status_list_u,
                                    )
                                    .unwrap();
                                    let del_c = compute_delete_group_preview(
                                        &u.group,
                                        &viewer,
                                        &status_list_c,
                                    )
                                    .unwrap();
                                    assert_eq!(
                                        del_u, del_c,
                                        "Delete preview leaked claim via retarget!"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn theorem_3_error_and_status_oracle_resistance() {
    let u = FormalUniverse::build(false, false);

    for (recip_id, recip_target) in u.initial_target_configs() {
        for creator in u.initial_creators() {
            let base = u.base_present(recip_id.clone(), recip_target.clone(), creator);
            let variants = u.all_wf_claim_variants(&base);

            for actor in u.all_actors() {
                for req_target in u.requested_targets() {
                    let mut p0 = variants[0].clone();
                    let expected_result = apply_edit_present(
                        &mut p0,
                        &actor,
                        &u.group,
                        u.edit_input(),
                        req_target.clone(),
                        u.t1,
                    );

                    // Must NEVER return Conflict regardless of claim state
                    assert!(
                        !matches!(expected_result, Err(DomainError::Conflict(_))),
                        "apply_edit_present must never emit Conflict oracle"
                    );

                    for v in &variants[1..] {
                        let mut pv = v.clone();
                        let actual_result = apply_edit_present(
                            &mut pv,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            req_target.clone(),
                            u.t1,
                        );
                        assert_eq!(
                            actual_result, expected_result,
                            "ORACLE LEAK: result differed by claim state (actor={actor}, req={req_target:?})"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn theorem_4_authorization_containment_provenance_and_anti_enumeration_ordering() {
    let u = FormalUniverse::build(false, false);

    // 4a. Non-member ALWAYS gets NotGroupMember even on cross-group present / missing target
    let mut foreign_present = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::AccountUser(u.u_creator.clone())),
        Some(u.u_creator.clone()),
    );
    foreign_present.group_id = GroupId::new("grp_other");
    assert_eq!(
        apply_edit_present(
            &mut foreign_present.clone(),
            &u.u_outsider,
            &u.group,
            u.edit_input(),
            Some(RecipientTarget::ManagedPerson(u.mp_missing.clone())),
            u.t1,
        ),
        Err(DomainError::NotGroupMember)
    );

    // 4b. Member editing a present from another group ALWAYS gets NotFound before auth/target checks
    assert_eq!(
        apply_edit_present(
            &mut foreign_present,
            &u.u_member2,
            &u.group,
            u.edit_input(),
            Some(RecipientTarget::AccountUser(u.u_outsider.clone())),
            u.t1,
        ),
        Err(DomainError::NotFound)
    );

    // 4c. Unauthorized member (cannot manage present) ALWAYS gets Forbidden even with missing target
    let creator_wish = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::AccountUser(u.u_creator.clone())),
        Some(u.u_creator.clone()),
    );
    for req in [
        None,
        Some(RecipientTarget::AccountUser(u.u_outsider.clone())),
        Some(RecipientTarget::ManagedPerson(u.mp_missing.clone())),
        Some(RecipientTarget::Subgroup(u.sg_missing.clone())),
    ] {
        assert_eq!(
            apply_edit_present(
                &mut creator_wish.clone(),
                &u.u_member2,
                &u.group,
                u.edit_input(),
                req,
                u.t1,
            ),
            Err(DomainError::Forbidden),
            "Unauthorized manager must get Forbidden before target existence check"
        );
    }

    // 4d. Non-admin retargeting own wish to ANY other AccountUser (member OR outsider) -> Forbidden
    let m2_wish = u.base_present(
        u.u_member2.clone(),
        Some(RecipientTarget::AccountUser(u.u_member2.clone())),
        Some(u.u_member2.clone()),
    );
    for other_uid in [&u.u_creator, &u.u_admin, &u.u_member1, &u.u_outsider] {
        assert_eq!(
            apply_edit_present(
                &mut m2_wish.clone(),
                &u.u_member2,
                &u.group,
                u.edit_input(),
                Some(RecipientTarget::AccountUser(other_uid.clone())),
                u.t1,
            ),
            Err(DomainError::Forbidden),
            "Non-admin targeting AccountUser({other_uid}) must get Forbidden (never NotFound oracle)"
        );
    }

    // 4e. Non-admin editing spouse-created sg1 wish:
    // - CAN move to self (AccountUser(u_member1)) or ManagedPerson(mp1/mp2)
    // - CANNOT move to sg2 or sg_missing -> Forbidden (NEVER NotFound, NEVER hijacks created_by)
    let spouse_sg1_wish = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::Subgroup(u.sg1.clone())),
        Some(u.u_creator.clone()),
    );
    for forbidden_sg in [&u.sg2, &u.sg_missing] {
        let mut attempt = spouse_sg1_wish.clone();
        assert_eq!(
            apply_edit_present(
                &mut attempt,
                &u.u_member1,
                &u.group,
                u.edit_input(),
                Some(RecipientTarget::Subgroup(forbidden_sg.clone())),
                u.t1,
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(attempt, spouse_sg1_wish);
    }
    let mut moved_to_self = spouse_sg1_wish.clone();
    apply_edit_present(
        &mut moved_to_self,
        &u.u_member1,
        &u.group,
        u.edit_input(),
        Some(RecipientTarget::AccountUser(u.u_member1.clone())),
        u.t1,
    )
    .unwrap();
    // Creator provenance is NEVER hijacked!
    assert_eq!(moved_to_self.created_by, Some(u.u_creator.clone()));

    // 4f. Non-admin who DID author a wish (modern OR legacy AccountUser) CAN move it to sg2
    // and retains created_by + can_manage_present
    let legacy_m1_wish = u.base_present(u.u_member1.clone(), None, None);
    assert!(is_present_authored_by(&legacy_m1_wish, &u.u_member1));
    let mut moved_legacy = legacy_m1_wish.clone();
    apply_edit_present(
        &mut moved_legacy,
        &u.u_member1,
        &u.group,
        u.edit_input(),
        Some(RecipientTarget::Subgroup(u.sg2.clone())),
        u.t1,
    )
    .unwrap();
    assert_eq!(moved_legacy.created_by, Some(u.u_member1.clone()));
    assert!(can_manage_present(&moved_legacy, &u.u_member1, &u.group));

    // 4g. Admin retargeting to missing/cross-group AccountUser/ManagedPerson/Subgroup -> NotFound
    for missing in [
        RecipientTarget::AccountUser(u.u_outsider.clone()),
        RecipientTarget::ManagedPerson(u.mp_missing.clone()),
        RecipientTarget::Subgroup(u.sg_missing.clone()),
    ] {
        let mut attempt = creator_wish.clone();
        assert_eq!(
            apply_edit_present(
                &mut attempt,
                &u.u_admin,
                &u.group,
                u.edit_input(),
                Some(missing),
                u.t1,
            ),
            Err(DomainError::NotFound)
        );
        assert_eq!(attempt, creator_wish);
    }
}

#[test]
fn theorem_5_claim_conservation_unconditional_reset_and_idempotence() {
    let u = FormalUniverse::build(false, false);

    for (recip_id, recip_target) in u.initial_target_configs() {
        for creator in u.initial_creators() {
            let base = u.base_present(recip_id.clone(), recip_target.clone(), creator);
            let old_target = base.effective_target();

            for before in u.all_wf_claim_variants(&base) {
                for actor in u.in_group_members() {
                    if !can_manage_present(&before, &actor, &u.group) {
                        continue;
                    }

                    // 5a. Omitted target OR identical target (incl. legacy recipient_target: None)
                    // strictly conserves claim & purchase state!
                    for same_req in [None, Some(old_target.clone())] {
                        let mut after = before.clone();
                        apply_edit_present(
                            &mut after,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            same_req,
                            u.t1,
                        )
                        .expect("same-target edit by authorized manager must succeed");

                        assert_eq!(after.effective_target(), old_target);
                        assert_eq!(after.recipient_id, before.recipient_id);
                        assert_eq!(after.recipient_target, before.recipient_target);
                        assert_eq!(after.created_by, before.created_by);
                        assert_eq!(after.claimed_by, before.claimed_by);
                        assert_eq!(after.claimed_at, before.claimed_at);
                        assert_eq!(after.purchased, before.purchased);
                    }

                    // 5b. Any authorized target change unconditionally clears claim/purchase state
                    // and repeating the edit is strictly idempotent.
                    for req_target in u.requested_targets().into_iter().flatten() {
                        if req_target == old_target {
                            continue;
                        }
                        let mut after_once = before.clone();
                        if apply_edit_present(
                            &mut after_once,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            Some(req_target.clone()),
                            u.t1,
                        )
                        .is_ok()
                        {
                            assert_eq!(after_once.effective_target(), req_target);
                            assert_eq!(after_once.recipient_target, Some(req_target.clone()));
                            assert_eq!(after_once.claimed_by, None);
                            assert_eq!(after_once.claimed_at, None);
                            assert!(!after_once.purchased);

                            let mut after_twice = after_once.clone();
                            apply_edit_present(
                                &mut after_twice,
                                &actor,
                                &u.group,
                                u.edit_input(),
                                Some(req_target),
                                u.t1,
                            )
                            .expect("idempotent second edit must succeed");
                            assert_eq!(after_twice, after_once);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn theorem_6_mail_surprise_shield_non_leakage_and_reassignment_copy_soundness() {
    let u = FormalUniverse::build(false, false);

    for (recip_id, recip_target) in u.initial_target_configs() {
        for creator in u.initial_creators() {
            let base = u.base_present(recip_id.clone(), recip_target.clone(), creator);
            for before in u.all_wf_claim_variants(&base) {
                for actor in u.in_group_members() {
                    for req_target in u.requested_targets() {
                        let mut after = before.clone();
                        if apply_edit_present(
                            &mut after,
                            &actor,
                            &u.group,
                            u.edit_input(),
                            req_target,
                            u.t1,
                        )
                        .is_err()
                        {
                            continue;
                        }

                        let recipients = select_mail_recipients_for_present_event(
                            &u.group,
                            &before,
                            &actor,
                            MailEventKind::ClaimedWishEdited,
                        );

                        // 6a. Unclaimed wishes NEVER trigger ClaimedWishEdited emails
                        if before.claimed_by.is_none() {
                            assert!(
                                recipients.is_empty(),
                                "Unclaimed wish must produce 0 ClaimedWishEdited recipients"
                            );
                        }

                        // 6b. Zero `before` recipients are EVER notified
                        for r in &recipients {
                            assert!(
                                !is_present_recipient(&before, r, &u.group),
                                "MAIL SURPRISE SHIELD VIOLATED: before-recipient {r} notified!"
                            );
                            assert_ne!(r, &actor, "Actor must not be emailed about own edit");
                            assert_eq!(
                                before.claimed_by.as_ref(),
                                Some(r),
                                "Only previous claimer may receive ClaimedWishEdited"
                            );
                        }

                        // 6c. Zero OTHER `after` recipients (anyone other than the former claimer)
                        // are EVER notified
                        for member in u.in_group_members() {
                            if is_present_recipient(&after, &member, &u.group)
                                && before.claimed_by.as_ref() != Some(&member)
                            {
                                assert!(
                                    !recipients.contains(&member),
                                    "Non-claimer after-recipient {member} must never be notified"
                                );
                            }
                        }

                        // 6d. Rendered email copy soundness for every actual recipient
                        let target_changed = before.effective_target() != after.effective_target();
                        let prev_name = u.resolve_target_name(&before);
                        let next_name = u.resolve_target_name(&after);
                        for buyer_id in &recipients {
                            let buyer_is_new_recipient =
                                is_present_recipient(&after, buyer_id, &u.group);
                            let rendered = render_claimed_wish_edited_email(
                                &u.users_map[buyer_id].name,
                                &u.group.name,
                                &prev_name,
                                &next_name,
                                buyer_is_new_recipient,
                                &before,
                                &after,
                                &u.group.currency,
                                "https://gifts.example.com",
                            );
                            assert!(!rendered.html.contains("/api/avatars/"));
                            assert!(!rendered.text.contains("/api/avatars/"));
                            if target_changed {
                                assert!(rendered.subject.contains("was reassigned"));
                                assert!(!rendered.html.contains("still active"));
                                assert!(!rendered.text.contains("remains active"));
                                assert!(rendered.html.contains("automatically released"));
                                assert!(rendered.text.contains("automatically released"));
                                if buyer_is_new_recipient {
                                    assert!(!rendered.html.contains("claim it again"));
                                    assert!(!rendered.text.contains("claim it again"));
                                }
                                if before.purchased {
                                    assert!(
                                        rendered
                                            .html
                                            .contains("previously marked this item as purchased")
                                    );
                                }
                            } else {
                                assert!(rendered.html.contains("Your claim is still active"));
                            }
                        }
                    }
                }
            }
        }
    }

    // 6e. Explicit XSS, dangerous URL scheme, CRLF header-injection, and Unicode Bidi witness
    let mut prev_mal = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::AccountUser(u.u_creator.clone())),
        Some(u.u_creator.clone()),
    );
    prev_mal.claimed_by = Some(u.u_admin.clone());
    prev_mal.claimed_at = Some(u.t0);
    prev_mal.purchased = true;
    prev_mal.name = "<script>alert('xss')</script>".to_owned();
    prev_mal.url = "javascript:alert(1)".to_owned();

    let mut after_mal = prev_mal.clone();
    after_mal.recipient_target = Some(RecipientTarget::ManagedPerson(u.mp1.clone()));
    after_mal.claimed_by = None;
    after_mal.claimed_at = None;
    after_mal.purchased = false;
    after_mal.name = "<img src=x onerror=alert(2)>".to_owned();
    after_mal.url = "javascript:evil()".to_owned();

    let sanitized = render_claimed_wish_edited_email(
        "Bob <b>Buyer</b>",
        "Winter\r\nBcc: evil@attacker.com\u{202E}Circle",
        "Alice <script>pwn()</script>",
        "Leo <img src=x onerror=alert(3)>",
        false,
        &prev_mal,
        &after_mal,
        "EUR",
        "https://gifts.example.com",
    );
    assert!(!sanitized.subject.contains('\r'));
    assert!(!sanitized.subject.contains('\n'));
    assert!(!sanitized.subject.contains('\u{202E}'));
    assert!(!sanitized.html.contains("<script>"));
    assert!(!sanitized.html.contains("<img src=x"));
    assert!(!sanitized.html.contains("href=\"javascript:"));
    assert!(!sanitized.html.contains("/api/avatars/"));

    // 6f. Auto-mail preference opt-out witness for ClaimedWishEdited
    let mut prefs_default = MailPreferences::default_for(u.u_admin.clone(), u.t0);
    assert!(should_deliver_auto_mail(
        &prefs_default,
        MailEventKind::ClaimedWishEdited
    ));
    prefs_default.notify_gift_coordination = false;
    assert!(!should_deliver_auto_mail(
        &prefs_default,
        MailEventKind::ClaimedWishEdited
    ));
    let mut prefs_master_off = MailPreferences::default_for(u.u_admin.clone(), u.t0);
    prefs_master_off.all_emails_enabled = false;
    assert!(!should_deliver_auto_mail(
        &prefs_master_off,
        MailEventKind::ClaimedWishEdited
    ));
}

#[test]
fn theorem_7_budget_and_group_status_partition_invariants_after_retargeting() {
    let u = FormalUniverse::build(false, false);

    let mut subgroup_budgets = BTreeMap::new();
    subgroup_budgets.insert(u.sg1.clone(), 10_000);
    subgroup_budgets.insert(u.sg2.clone(), 10_000);

    // Background claimed wish on mp2 (unassigned, €25) so multi-wish budget deltas are exact
    let mut bg_claimed = u.base_present(
        u.u_creator.clone(),
        Some(RecipientTarget::ManagedPerson(u.mp2.clone())),
        Some(u.u_creator.clone()),
    );
    bg_claimed.id = PresentId::new("pres_bg_budget");
    bg_claimed.price_cents = Some(2_500);

    for (recip_id, recip_target) in u.initial_target_configs() {
        let base = u.base_present(recip_id, recip_target, Some(u.u_creator.clone()));
        for before in u.all_wf_claim_variants(&base) {
            for actor in u.in_group_members() {
                for req_target in u.requested_targets() {
                    let mut after = before.clone();
                    if apply_edit_present(
                        &mut after,
                        &actor,
                        &u.group,
                        u.edit_input(),
                        req_target,
                        u.t1,
                    )
                    .is_err()
                    {
                        continue;
                    }

                    let target_changed = before.effective_target() != after.effective_target();

                    // 7a. Budget exact partition & multi-wish delta reconciliation
                    for buyer in u.in_group_members() {
                        let mut bg_for_buyer = bg_claimed.clone();
                        bg_for_buyer.claimed_by = Some(buyer.clone());
                        bg_for_buyer.claimed_at = Some(u.t0);
                        bg_for_buyer.purchased = false;

                        let presents_before = [before.clone(), bg_for_buyer.clone()];
                        let presents_after = [after.clone(), bg_for_buyer];

                        let plan = BudgetPlan {
                            group_id: u.group.id.clone(),
                            user_id: buyer.clone(),
                            total_budget_cents: Some(25_000),
                            subgroup_budgets: subgroup_budgets.clone(),
                            updated_at: u.t0,
                        };
                        let b_before =
                            compute_budget_summary(&u.group, &buyer, &presents_before, Some(&plan));
                        let b_after =
                            compute_budget_summary(&u.group, &buyer, &presents_after, Some(&plan));

                        let sg_committed: u64 =
                            b_after.subgroups.iter().map(|s| s.committed_cents).sum();
                        let sg_purchased: u64 =
                            b_after.subgroups.iter().map(|s| s.purchased_cents).sum();
                        assert_eq!(
                            sg_committed + b_after.unassigned.committed_cents,
                            b_after.total_committed_cents
                        );
                        assert_eq!(
                            sg_purchased + b_after.unassigned.purchased_cents,
                            b_after.total_purchased_cents
                        );
                        assert!(b_after.total_purchased_cents <= b_after.total_committed_cents);

                        if before.claimed_by.as_ref() == Some(&buyer) {
                            if target_changed {
                                // Former buyer loses exactly 6_800 cents, keeping the 2_500 bg wish
                                assert_eq!(b_before.total_committed_cents, 6_800 + 2_500);
                                assert_eq!(b_after.total_committed_cents, 2_500);
                                assert_eq!(b_after.total_purchased_cents, 0);
                                assert_eq!(b_after.total_item_count, 1);
                            } else {
                                // Same-target price edit (6_800 -> 7_500) yields exact +700 delta
                                assert_eq!(b_before.total_committed_cents, 6_800 + 2_500);
                                assert_eq!(b_after.total_committed_cents, 7_500 + 2_500);
                                assert_eq!(b_after.total_item_count, 2);
                            }
                        }
                    }

                    // 7b. Group Status exact wish-count, kind, pricing & bought non-disclosure
                    let mut after_flipped_purchased = after.clone();
                    if after_flipped_purchased.claimed_by.is_some() {
                        after_flipped_purchased.purchased = !after_flipped_purchased.purchased;
                    }
                    let slice_after = std::slice::from_ref(&after);
                    let slice_flipped = std::slice::from_ref(&after_flipped_purchased);

                    for viewer in u.in_group_members() {
                        let st =
                            compute_group_status(&u.group, &viewer, &u.users_map, slice_after)
                                .unwrap();
                        let st_flipped =
                            compute_group_status(&u.group, &viewer, &u.users_map, slice_flipped)
                                .unwrap();
                        // Bought-gift non-disclosure: purchased=false vs purchased=true is identical
                        assert_eq!(st, st_flipped);

                        let sg_sum: usize =
                            st.subgroups.iter().map(|s| s.total_wish_count).sum();
                        assert_eq!(
                            sg_sum + st.unassigned.total_wish_count,
                            st.totals.total_wish_count
                        );
                        assert_eq!(st.totals.total_wish_count, 1);
                        assert_eq!(
                            st.totals.member_wish_count
                                + st.totals.managed_person_wish_count
                                + st.totals.shared_wish_count,
                            st.totals.total_wish_count
                        );
                        assert_eq!(
                            st.totals.priced_wish_count + st.totals.unpriced_wish_count,
                            st.totals.total_wish_count
                        );
                        assert_eq!(
                            st.coordination.eligible_wish_count
                                + st.coordination.shielded_own_wish_count,
                            st.totals.total_wish_count
                        );
                        let bucket_sum: usize = st
                            .subgroups
                            .iter()
                            .map(|s| {
                                s.member_wish_count
                                    + s.managed_person_wish_count
                                    + s.shared_wish_count
                            })
                            .sum::<usize>()
                            + st.unassigned.member_wish_count
                            + st.unassigned.managed_person_wish_count
                            + st.unassigned.shared_wish_count;
                        assert_eq!(bucket_sum, st.totals.total_wish_count);

                        // Exact has_wishes consistency for the target entity
                        match after.effective_target() {
                            RecipientTarget::AccountUser(uid) => {
                                let m = st
                                    .subgroups
                                    .iter()
                                    .flat_map(|s| s.members.iter())
                                    .chain(st.unassigned.members.iter())
                                    .find(|m| m.id == uid)
                                    .unwrap();
                                assert!(m.has_wishes && m.wish_count == 1);
                            }
                            RecipientTarget::ManagedPerson(mp_id) => {
                                let mp = st
                                    .subgroups
                                    .iter()
                                    .flat_map(|s| s.managed_persons.iter())
                                    .chain(st.unassigned.managed_persons.iter())
                                    .find(|mp| mp.id == mp_id)
                                    .unwrap();
                                assert!(mp.has_wishes && mp.wish_count == 1);
                            }
                            RecipientTarget::Subgroup(sg_id) => {
                                let sg = st
                                    .subgroups
                                    .iter()
                                    .find(|s| s.id == sg_id)
                                    .unwrap();
                                assert_eq!(sg.shared_wish_count, 1);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn theorem_8_dto_target_resolution_soundness_and_ambiguity_rejection() {
    let base_req = || UpsertPresentRequest {
        name: "Kettle".to_owned(),
        description: "Cream".to_owned(),
        url: "https://example.com/k".to_owned(),
        image_url: None,
        price_cents: Some(5000),
        target: None,
        target_kind: None,
        target_id: None,
    };

    // (false, false, false): Omitted -> Ok(None)
    assert_eq!(base_req().resolve_target().unwrap(), None);

    // (true, false, false) & (false, true, true): Valid nested and flat targets
    for (kind, id, expected) in [
        (
            "account_user",
            "u1",
            RecipientTarget::AccountUser(UserId::new("u1")),
        ),
        (
            "managed_person",
            "mp1",
            RecipientTarget::ManagedPerson(ManagedPersonId::new("mp1")),
        ),
        (
            "subgroup",
            "sg1",
            RecipientTarget::Subgroup(SubgroupId::new("sg1")),
        ),
    ] {
        let mut req = base_req();
        req.target = Some(PresentTargetRequest {
            kind: kind.to_owned(),
            id: format!("  {id}  "),
        });
        assert_eq!(req.resolve_target().unwrap(), Some(expected.clone()));

        let mut flat = base_req();
        flat.target_kind = Some(kind.to_ascii_uppercase());
        flat.target_id = Some(id.to_owned());
        assert_eq!(flat.resolve_target().unwrap(), Some(expected));
    }

    // All remaining 5 invalid presence combinations of (target, target_kind, target_id)
    // 1. (true, true, true) — both nested and flat
    let mut mixed_both = base_req();
    mixed_both.target = Some(PresentTargetRequest {
        kind: "subgroup".to_owned(),
        id: "sg1".to_owned(),
    });
    mixed_both.target_kind = Some("managed_person".to_owned());
    mixed_both.target_id = Some("mp1".to_owned());
    assert!(matches!(
        mixed_both.resolve_target(),
        Err(DomainError::ValidationError(_))
    ));

    // 2. (true, true, false) — nested + flat kind
    let mut mixed_kind = base_req();
    mixed_kind.target = Some(PresentTargetRequest {
        kind: "subgroup".to_owned(),
        id: "sg1".to_owned(),
    });
    mixed_kind.target_kind = Some("subgroup".to_owned());
    assert!(matches!(
        mixed_kind.resolve_target(),
        Err(DomainError::ValidationError(_))
    ));

    // 3. (true, false, true) — nested + flat id
    let mut mixed_id = base_req();
    mixed_id.target = Some(PresentTargetRequest {
        kind: "subgroup".to_owned(),
        id: "sg1".to_owned(),
    });
    mixed_id.target_id = Some("mp1".to_owned());
    assert!(matches!(
        mixed_id.resolve_target(),
        Err(DomainError::ValidationError(_))
    ));

    // 4. (false, true, false) — flat kind only
    let mut partial_kind = base_req();
    partial_kind.target_kind = Some("subgroup".to_owned());
    assert!(matches!(
        partial_kind.resolve_target(),
        Err(DomainError::ValidationError(_))
    ));

    // 5. (false, false, true) — flat id only
    let mut partial_id = base_req();
    partial_id.target_id = Some("sg1".to_owned());
    assert!(matches!(
        partial_id.resolve_target(),
        Err(DomainError::ValidationError(_))
    ));

    // Empty/whitespace ID, whitespace-only kind, and unknown kind -> ValidationError
    for (kind, id) in [
        ("subgroup", "   "),
        ("   ", "sg1"),
        ("pending_member", "pm1"),
    ] {
        let mut bad = base_req();
        bad.target = Some(PresentTargetRequest {
            kind: kind.to_owned(),
            id: id.to_owned(),
        });
        assert!(matches!(
            bad.resolve_target(),
            Err(DomainError::ValidationError(_))
        ));
    }
}
