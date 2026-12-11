//! Formal Verification of the "A Present For All" Gift-Matching Protocol in Verus.
//!
//! This module formally models and verifies the core privacy, authorization,
//! exclusivity, subgroup partitioning, budget arithmetic, and inductive safety
//! invariants of the generalized gift-matching domain:
//!
//! 1. **Generalized Recipient Targets (`RecipientTarget`)**:
//!    - `AccountUser(UserId)` — authenticated member who can log in.
//!    - `ManagedPerson(ManagedPersonId)` — non-login person (e.g., child).
//!    - `Subgroup(SubgroupId)` — family / subgroup unit containing account members
//!      and managed persons.
//! 2. **Unified Recipient Predicate (`is_recipient`)**:
//!    - `AccountUser(u) => actor == u`
//!    - `ManagedPerson(_) => false`
//!    - `Subgroup(sg) => s.subgroups.contains_key(sg) && s.subgroups[sg].account_members.contains(actor)`
//! 3. **Generalized Recipient Blindness & Observational/Oracle Non-Interference**:
//!    - Whenever `is_recipient(s, p, viewer)` (whether individual OR member of the
//!      target subgroup), `project_present(s, p_id, viewer)` ALWAYS redacts
//!      `claimed_by: None` and `purchased: false`.
//!    - Two well-formed states differing only in `claimed_by`/`purchased` on `p_id`
//!      produce identical views across the entire system AND identical
//!      `Err(SelfActionForbidden)` on `claim_present`, `unclaim_present`, and
//!      `mark_purchased` (zero oracle leakage even for subgroup gifts).
//! 4. **Full Group Visibility for Managed Persons & Subgroup Non-Members**:
//!    - For any present targeting `ManagedPerson(mp)`, EVERY signed-in group member
//!      (including the parent who created the child's gift) sees exact `claimed_by`
//!      and `purchased` status, preventing duplicate gifts for children.
//!    - For any present targeting `Subgroup(sg)` and any group member `v` NOT in
//!      `sg.account_members`, `v` sees exact `claimed_by` and `purchased` status.
//! 5. **Exclusive Subgroup Partition & Active-Claim Assignment Safety**:
//!    - Within each group, every account member belongs to at most ONE subgroup;
//!      every managed person belongs to at most ONE subgroup globally.
//!    - `assign_member_to_subgroup` MUST reject if the user currently holds an
//!      active claim (`claimed_by == Some(u)`) on any present targeting that
//!      subgroup, preserving `wf(s')` (no active claimer is ever a recipient of
//!      their own claimed gift).
//! 6. **Exclusivity (No Double-Buying), Authorization & Non-Member Isolation**:
//!    - Only unclaimed presents can be claimed; once claimed by `b1`, all other
//!      claim attempts fail leaving `claimed_by == Some(b1)`.
//!    - Only the current claimant can unclaim or toggle `purchased`;
//!      `purchased ==> claimed_by.is_some()`; non-members have zero read/write access.
//! 7. **Gift Prices & Private Budget Arithmetic Proofs**:
//!    - Bounded `price_cents: Option<nat>` (`<= MAX_PRICE_CENTS`) on `Present` and
//!      per-group private `BudgetPlan` per owner.
//!    - Exact partition sum-preservation: sum of committed cents across all subgroup
//!      buckets PLUS the unassigned bucket EQUALS `total_committed_cents`.
//!    - `total_purchased_cents <= total_committed_cents` (and per-bucket).
//!    - Exact integer `budget_status(budget, committed)` soundness (zero float drift).
//!    - Strict `view_budget` / budget mutation privacy isolation (`viewer == owner`).
//! 8. **Safe Group Deletion (Ownership, Surprise-Shield Preview & Cross-Group Isolation)**:
//!    - Every `Group` tracks its creator (`created_by: UserId`), with invariant
//!      `g.members.contains(g.created_by)` preserved across all transitions.
//!    - `preview_delete_group(s, actor, group_id)` authorizes only the group creator
//!      and computes impact counts where `visible_other_claimed_count` strictly excludes
//!      claims on presents where `is_recipient(s, p, actor)` (both personal AND subgroup
//!      wishes), proven non-interfering (`lemma_delete_group_preview_non_interference`).
//!    - `delete_group(s, actor, group_id)` atomically removes the group and all its
//!      subgroups, managed persons, presents, and budgets with zero orphaned records and
//!      100% preservation of every other group (`lemma_delete_group_preserves_wf_and_isolates_other_groups`).
//! 9. **Third-Party Email Notification & Delivery Log Protocol (Theorems 20–24)**:
//!    - Per-user `MailPreferences` (defaulting to all-enabled), 10 `MailEventKind`
//!      variants, `MailDeliveryLogEntry`, and `MailDispatchOutcome`.
//!    - Surprise-Shield recipient filtering: personal AND subgroup recipients are
//!      NEVER notified for `ClaimedWishEdited`, `ClaimedWishRemoved`, or
//!      `ClaimReleased` (`lemma_mail_surprise_shield_recipient_never_notified`).
//!    - Opt-out enforcement across master toggle and category flags
//!      (`lemma_mail_opt_out_respected`).
//!    - Personal mail activity log non-interference: zero side-channel leak to
//!      personal or subgroup recipients (`lemma_mail_activity_log_surprise_shield_non_interference`).
//!    - Self-only, Surprise-Shield-blind shopping list mail
//!      (`lemma_shopping_list_mail_self_only_and_blind`).
//!    - Best-effort mail dispatch on `edit_present` / `remove_present` proving zero
//!      buyer-discovery oracle regardless of provider success/skip/failure
//!      (`lemma_claimed_wish_edit_delete_zero_mail_oracle`).
//! 10. **Group Admins & Per-Admin Hide/Unhide Bought Presents (Theorems 25–29)**:
//!    - Every `Group` tracks `admins: Set<UserId>` and `admin_reveal_own_claims: Set<UserId>`
//!      with global invariants `g.admins.contains(g.created_by)`,
//!      `g.admins.subset_of(g.members)`, and `g.admin_reveal_own_claims.subset_of(g.admins)`.
//!    - Creator protection, admin hierarchy enforcement, and atomic reveal revocation
//!      on demotion (`lemma_admin_hierarchy_and_creator_protection`).
//!    - Non-admins can never toggle reveal or see own claims
//!      (`lemma_non_admin_never_reveals_own_claims`).
//!    - Hidden admins (including newly created groups and newly promoted admins) enjoy
//!      strict Surprise Shield non-interference across personal and subgroup wishes
//!      (`lemma_hidden_admin_strict_surprise_shield`).
//!    - Unhiding is strictly per-user and per-group, never permits self-claiming or
//!      weakens private budget isolation, and is instantaneously reversible
//!      (`lemma_unhidden_admin_isolation_reversibility_and_invariants`).
//!    - Admin wish creation for another member preserves `wf` and recipient blindness
//!      even after claim & purchase (`lemma_admin_add_wish_for_member_preserves_wf_and_blindness`).
//! 11. **Multi-Country Compliance: Consent/GPC, COPPA/GDPR Art. 8, GDPR Art. 15/20 DSAR Export, & GDPR Art. 17 Erasure (Theorems 30–37)**:
//!    - Per-user `ConsentRecord` in `SystemState.consents` with 180-day TTL (`CONSENT_TTL_SECONDS`)
//!      enforcing default-deny on absent/expired consent (`lemma_consent_default_deny_and_ttl_enforcement`)
//!      and unconditional GPC suppression of non-essential categories
//!      (`lemma_gpc_signal_suppresses_non_essential_consent`).
//!    - COPPA / GDPR Art. 8 minor data minimization on `ManagedPerson` (`is_minor`, `has_email`,
//!      `parental_consent_attested`) with global invariant `mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested)`
//!      (`lemma_coppa_minor_data_minimization`).
//!    - GDPR Art. 15/20 DSAR portable data export (`export_user_data`) with unconditional
//!      GDPR Art. 15(4) Surprise Shield non-interference EVEN for admins with `admin_reveal_own_claims`
//!      enabled (`lemma_dsar_export_gdpr_art15_4_surprise_shield_non_interference`) and strict
//!      owner isolation (`lemma_dsar_export_strict_owner_isolation`).
//!    - GDPR Art. 17 complete account erasure (`erase_user_account`) integrated with group admins,
//!      reveal flags, creator transfer, solo-group deletion, and `created_by` scrubbing with zero
//!      residuals (`lemma_gdpr_art17_erasure_preserves_wf_and_leaves_zero_residuals`) and strict
//!      preservation of unrelated groups and other users (`lemma_gdpr_art17_erasure_preserves_other_users_and_groups`).
//! 12. **Inductive System Invariant Preservation & Verified Executable Refinement**:
//!    - `wf` holds for `init_state()`, is preserved by every transition (all 25 protocol actions),
//!      and holds for every reachable state along any finite sequence of actions
//!      (`lemma_compliance_invariants_inductive_across_traces`).
//!    - Concrete executable Rust state machine (`ExecSystemState`),
//!      `exec_budget_status`, `exec_should_deliver_auto_mail`,
//!      `exec_select_mail_recipients_for_present_event`, group-admin & reveal-toggle operations,
//!      `exec_record_consent`, `exec_consent_allows_external_media`, `exec_check_coppa_minor`,
//!      `exec_export_user_data`, and `exec_erase_user_account` provably refine the abstract
//!      specification with ZERO shortcuts (`admit`, `assume`, `external_body`, `unsafe`).

use vstd::prelude::*;

verus! {

// ============================================================================
// 1. Domain Types & Constants
// ============================================================================

pub type UserId = u64;
pub type GroupId = u64;
pub type PresentId = u64;
pub type ContentId = u64;
pub type ManagedPersonId = u64;
pub type SubgroupId = u64;

/// Maximum valid price for a single present in cents ($1,000,000.00).
/// Matches production `src/domain/rules.rs::MAX_PRICE_CENTS`.
pub const MAX_PRICE_CENTS: u64 = 100_000_000;

/// 180-day consent TTL in seconds (180 * 86_400 = 15_552_000s).
/// Matches GDPR / ePrivacy semi-annual consent renewal requirement.
pub const CONSENT_TTL_SECONDS: u64 = 15_552_000;

/// Generalized recipient target for a wishlist item.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RecipientTarget {
    /// Authenticated member who can sign in.
    AccountUser(UserId),
    /// Non-login person (e.g., child) managed within a group.
    ManagedPerson(ManagedPersonId),
    /// Family / subgroup unit containing account members and managed persons.
    Subgroup(SubgroupId),
}

/// Exact budget utilization classification.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BudgetStatus {
    Under,
    Near,
    Over,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ProtocolError {
    GroupAlreadyExists,
    GroupNotFound,
    PresentAlreadyExists,
    PresentNotFound,
    NotGroupMember,
    SelfActionForbidden,
    AlreadyClaimed,
    NotClaimedByActor,
    NotRecipient,
    ManagedPersonAlreadyExists,
    ManagedPersonNotFound,
    SubgroupAlreadyExists,
    SubgroupNotFound,
    SubgroupWrongGroup,
    TargetNotInGroup,
    MemberAlreadyInSubgroup,
    ManagedPersonAlreadyInSubgroup,
    ActiveClaimConflict,
    PriceExceedsMax,
    NotBudgetOwner,
    Forbidden,
    MinorPolicyViolation,
}

/// Abstract specification model of a gift wishlist item.
pub ghost struct Present {
    pub id: PresentId,
    pub group_id: GroupId,
    pub target: RecipientTarget,
    pub created_by: UserId,
    pub content_id: ContentId,
    pub price_cents: Option<nat>,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

/// Abstract specification model of a gift-exchange group.
pub ghost struct Group {
    pub id: GroupId,
    pub created_by: UserId,
    pub members: Set<UserId>,
    pub admins: Set<UserId>,
    pub admin_reveal_own_claims: Set<UserId>,
}

/// Abstract specification model of a non-login managed person (e.g., a child).
/// Tracks COPPA / GDPR Art. 8 minor data-minimization flags.
pub ghost struct ManagedPerson {
    pub id: ManagedPersonId,
    pub group_id: GroupId,
    pub created_by: UserId,
    pub is_minor: bool,
    pub has_email: bool,
    pub parental_consent_attested: bool,
}

/// Abstract specification model of a family / subgroup unit within a group.
pub ghost struct Subgroup {
    pub id: SubgroupId,
    pub group_id: GroupId,
    pub account_members: Set<UserId>,
    pub managed_members: Set<ManagedPersonId>,
}

/// Abstract specification model of a user's private budget plan within a group.
pub ghost struct BudgetPlan {
    pub owner: UserId,
    pub total_budget: Option<nat>,
    pub subgroup_budgets: Map<SubgroupId, nat>,
}

/// Per-user third-party email notification preferences.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct MailPreferences {
    pub all_emails_enabled: bool,
    pub notify_invites_and_membership: bool,
    pub notify_wishlist_updates: bool,
    pub notify_gift_coordination: bool,
    pub notify_circle_lifecycle: bool,
}

/// All supported email notification & explicit mail event kinds.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MailEventKind {
    CircleInvite,
    ShoppingListSummary,
    WishlistReminder,
    TestEmail,
    MemberJoined,
    WishAdded,
    ClaimedWishEdited,
    ClaimedWishRemoved,
    ClaimReleased,
    GroupDeleted,
}

/// Mail delivery log entry scoped strictly to `owner`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct MailDeliveryLogEntry {
    pub owner: UserId,
    pub group_id: GroupId,
    pub kind: MailEventKind,
    pub reveals_claim_info: bool,
    pub subject_present: Option<PresentId>,
}

/// Best-effort external mail provider dispatch outcome (e.g., Resend API).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MailDispatchOutcome {
    Sent,
    Skipped,
    Failed,
}

/// Abstract specification model of a self-only shopping list summary email.
pub ghost struct ShoppingListMail {
    pub recipient: UserId,
    pub group_id: GroupId,
    pub included_presents: Set<PresentId>,
    pub log_entry: MailDeliveryLogEntry,
}

/// Abstract specification model of a user's privacy consent & GPC record (ePrivacy / GDPR / CCPA).
pub ghost struct ConsentRecord {
    pub necessary: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_applied: bool,
    pub expires_at: nat,
}

/// Abstract specification model of the entire gift-matching system state.
pub ghost struct SystemState {
    pub groups: Map<GroupId, Group>,
    pub managed_persons: Map<ManagedPersonId, ManagedPerson>,
    pub subgroups: Map<SubgroupId, Subgroup>,
    pub presents: Map<PresentId, Present>,
    pub budgets: Map<(GroupId, UserId), BudgetPlan>,
    pub mail_prefs: Map<UserId, MailPreferences>,
    pub consents: Map<UserId, ConsentRecord>,
}

/// Viewer-projected view of a present (abstract specification model).
pub ghost struct PresentView {
    pub id: PresentId,
    pub target: RecipientTarget,
    pub created_by: UserId,
    pub content_id: ContentId,
    pub price_cents: Option<nat>,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

/// My-Wishlist projection view for a recipient viewing their own present,
/// with optional per-admin opt-in reveal of claim and purchase status.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct RecipientWishlistItemView {
    pub present_id: PresentId,
    pub revealed_claimed_by: Option<UserId>,
    pub revealed_purchased: Option<bool>,
}

/// Surprise-Shield-safe delete impact preview (abstract specification model).
pub ghost struct DeleteGroupPreview {
    pub member_count: nat,
    pub managed_person_count: nat,
    pub subgroup_count: nat,
    pub present_count: nat,
    pub actor_claimed_count: nat,
    pub visible_other_claimed_count: nat,
}

/// Exported membership/role entry for a user in a group (GDPR Art. 15 / Art. 20 DSAR).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct ExportedGroupMembership {
    pub group_id: GroupId,
    pub is_creator: bool,
    pub is_admin: bool,
    pub reveal_own_claims_enabled: bool,
}

/// GDPR Art. 15 & Art. 20 portable user data export view.
/// Unconditionally enforces GDPR Art. 15(4) (third-party buyer rights/freedoms):
/// `my_wishes` ALWAYS projects via `project_present(s, p_id, actor)`, redacting
/// `claimed_by: None, purchased: false` even if `actor` is an admin with
/// `admin_reveal_own_claims` enabled!
pub ghost struct UserDataExportView {
    pub owner: UserId,
    pub consent: Option<ConsentRecord>,
    pub mail_prefs: MailPreferences,
    pub group_memberships: Map<GroupId, ExportedGroupMembership>,
    pub private_budgets: Map<GroupId, BudgetPlan>,
    pub own_claims: Map<PresentId, PresentView>,
    pub my_wishes: Map<PresentId, PresentView>,
}

/// All protocol actions for inductive trace verification.
pub ghost enum Action {
    CreateGroup { group_id: GroupId, creator: UserId },
    JoinGroup { group_id: GroupId, user: UserId },
    DeleteGroup { actor: UserId, group_id: GroupId },
    CreateManagedPerson {
        actor: UserId,
        group_id: GroupId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        has_email: bool,
        parental_consent_attested: bool,
    },
    UpdateManagedPerson {
        actor: UserId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        has_email: bool,
        parental_consent_attested: bool,
    },
    CreateSubgroup { actor: UserId, group_id: GroupId, sg_id: SubgroupId },
    AssignMemberToSubgroup { actor: UserId, group_id: GroupId, sg_id: SubgroupId, user: UserId },
    UnassignMemberFromSubgroup { actor: UserId, group_id: GroupId, sg_id: SubgroupId, user: UserId },
    AssignManagedPersonToSubgroup {
        actor: UserId,
        group_id: GroupId,
        sg_id: SubgroupId,
        mp_id: ManagedPersonId,
    },
    UnassignManagedPersonFromSubgroup {
        actor: UserId,
        group_id: GroupId,
        sg_id: SubgroupId,
        mp_id: ManagedPersonId,
    },
    AddPresent {
        actor: UserId,
        present_id: PresentId,
        group_id: GroupId,
        target: RecipientTarget,
        content_id: ContentId,
        price_cents: Option<nat>,
    },
    EditPresent {
        actor: UserId,
        present_id: PresentId,
        new_content_id: ContentId,
        new_price_cents: Option<nat>,
    },
    RemovePresent { actor: UserId, present_id: PresentId },
    ClaimPresent { actor: UserId, present_id: PresentId },
    UnclaimPresent { actor: UserId, present_id: PresentId },
    MarkPurchased { actor: UserId, present_id: PresentId, purchased: bool },
    SetTotalBudget {
        actor: UserId,
        group_id: GroupId,
        owner: UserId,
        total_budget: Option<nat>,
    },
    SetSubgroupBudget {
        actor: UserId,
        group_id: GroupId,
        owner: UserId,
        sg_id: SubgroupId,
        limit_cents: nat,
    },
    SetMailPreferences { user: UserId, prefs: MailPreferences },
    SetMemberAdmin {
        actor: UserId,
        group_id: GroupId,
        target_user: UserId,
        make_admin: bool,
    },
    SetAdminRevealOwnClaims {
        actor: UserId,
        group_id: GroupId,
        reveal: bool,
    },
    AdminAddMember {
        actor: UserId,
        group_id: GroupId,
        new_member: UserId,
    },
    AdminAddPresentForMember {
        actor: UserId,
        present_id: PresentId,
        group_id: GroupId,
        target_user: UserId,
        content_id: ContentId,
        price_cents: Option<nat>,
    },
    RecordConsent {
        actor: UserId,
        req_preferences: bool,
        req_external_media: bool,
        gpc_signal: bool,
        now: nat,
    },
    EraseUserAccount {
        actor: UserId,
    },
}

// ============================================================================
// 2. Unified Recipient Predicate, Subgroup Buckets & Budget Arithmetic Specs
// ============================================================================

/// Unified recipient predicate across all three `RecipientTarget` kinds:
/// - `AccountUser(u)` => `actor == u`
/// - `ManagedPerson(_)` => `false` (non-login people never authenticate)
/// - `Subgroup(sg)` => `sg` exists and `actor` is in `sg.account_members`
pub open spec fn is_recipient(s: SystemState, p: Present, actor: UserId) -> bool {
    match p.target {
        RecipientTarget::AccountUser(u) => actor == u,
        RecipientTarget::ManagedPerson(_) => false,
        RecipientTarget::Subgroup(sg) => {
            s.subgroups.contains_key(sg) && s.subgroups[sg].account_members.contains(actor)
        }
    }
}

/// Group-admin membership predicate: `u` is both a member and an active admin of `g`.
pub open spec fn is_group_admin(g: Group, u: UserId) -> bool {
    g.members.contains(u) && g.admins.contains(u)
}

/// Per-admin opt-in reveal predicate: `u` is an active group admin of `g` AND has
/// explicitly opted in to viewing claim/purchase status on their own wishlist in `g`.
pub open spec fn can_reveal_own_claims(g: Group, u: UserId) -> bool {
    is_group_admin(g, u) && g.admin_reveal_own_claims.contains(u)
}

/// Authorization predicate for editing or removing an existing present.
/// Matches production `src/domain/rules.rs::can_manage_present`:
/// - `AccountUser(u)` => `actor == u` OR `is_group_admin(s.groups[p.group_id], actor)`
/// - `ManagedPerson(_)` => ANY signed-in member of `p.group_id` (both parents/relatives)
/// - `Subgroup(_)` => members of the target subgroup OR `p.created_by`
///   OR `is_group_admin(s.groups[p.group_id], actor)`
/// Does NOT inspect `claimed_by` or `purchased` (preventing oracle leaks).
pub open spec fn can_manage_present(s: SystemState, p: Present, actor: UserId) -> bool {
    s.groups.contains_key(p.group_id)
        && s.groups[p.group_id].members.contains(actor)
        && match p.target {
            RecipientTarget::AccountUser(u) => {
                actor == u || is_group_admin(s.groups[p.group_id], actor)
            }
            RecipientTarget::ManagedPerson(_) => true,
            RecipientTarget::Subgroup(_) => {
                is_recipient(s, p, actor)
                    || actor == p.created_by
                    || is_group_admin(s.groups[p.group_id], actor)
            }
        }
}

/// Checks whether a price is within the valid bound `<= MAX_PRICE_CENTS`.
pub open spec fn valid_price(price_cents: Option<nat>) -> bool {
    match price_cents {
        Some(c) => c <= MAX_PRICE_CENTS as nat,
        None => true,
    }
}

/// Checks whether `user` currently holds an active claim on any present targeting `sg_id`.
pub open spec fn has_active_claim_on_subgroup(
    s: SystemState,
    user: UserId,
    sg_id: SubgroupId,
) -> bool {
    exists|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id)
            && s.presents[p_id].target == RecipientTarget::Subgroup(sg_id)
            && s.presents[p_id].claimed_by == Some(user)
}

/// Returns the subgroup assigned to `user` within `group_id`, if any.
pub open spec fn user_subgroup_in_group(
    s: SystemState,
    group_id: GroupId,
    user: UserId,
) -> Option<SubgroupId> {
    if exists|sg: SubgroupId|
        #[trigger] s.subgroups.contains_key(sg)
            && s.subgroups[sg].group_id == group_id
            && s.subgroups[sg].account_members.contains(user)
    {
        Some(choose|sg: SubgroupId|
            s.subgroups.contains_key(sg)
                && s.subgroups[sg].group_id == group_id
                && s.subgroups[sg].account_members.contains(user))
    } else {
        None
    }
}

/// Returns the subgroup assigned to `mp_id`, if any.
pub open spec fn managed_person_subgroup(
    s: SystemState,
    mp_id: ManagedPersonId,
) -> Option<SubgroupId> {
    if exists|sg: SubgroupId|
        #[trigger] s.subgroups.contains_key(sg)
            && s.subgroups[sg].managed_members.contains(mp_id)
    {
        Some(choose|sg: SubgroupId|
            s.subgroups.contains_key(sg)
                && s.subgroups[sg].managed_members.contains(mp_id))
    } else {
        None
    }
}

/// Maps a present to its budget bucket:
/// - `Subgroup(sg)` => `Some(sg)`
/// - `AccountUser(u)` => `u`'s assigned subgroup in `p.group_id` (or `None` = Unassigned)
/// - `ManagedPerson(mp)` => `mp`'s assigned subgroup (or `None` = Unassigned)
pub open spec fn present_bucket(s: SystemState, p: Present) -> Option<SubgroupId> {
    match p.target {
        RecipientTarget::Subgroup(sg) => Some(sg),
        RecipientTarget::AccountUser(u) => user_subgroup_in_group(s, p.group_id, u),
        RecipientTarget::ManagedPerson(mp) => managed_person_subgroup(s, mp),
    }
}

/// Exact integer budget status classification (zero floating-point drift).
/// Matches production `src/domain/rules.rs::budget_status`:
/// - `Over`  iff `committed > budget`
/// - `Near`  iff `budget > 0 && committed <= budget && committed * 100 >= budget * 85`
/// - `Under` iff `(budget == 0 && committed == 0) || committed * 100 < budget * 85`
pub open spec fn budget_status(budget: nat, committed: nat) -> BudgetStatus {
    if committed > budget {
        BudgetStatus::Over
    } else if budget > 0 && committed * 100 >= budget * 85 {
        BudgetStatus::Near
    } else {
        BudgetStatus::Under
    }
}

/// Price of a present in cents, defaulting to 0 when no price is set.
pub open spec fn present_price_or_zero(p: Present) -> nat {
    match p.price_cents {
        Some(c) => c,
        None => 0,
    }
}

/// Committed cents contributed by `p` for `buyer`.
pub open spec fn committed_cents_of(p: Present, buyer: UserId) -> nat {
    if p.claimed_by == Some(buyer) {
        present_price_or_zero(p)
    } else {
        0
    }
}

/// Purchased cents contributed by `p` for `buyer`.
pub open spec fn purchased_cents_of(p: Present, buyer: UserId) -> nat {
    if p.claimed_by == Some(buyer) && p.purchased {
        present_price_or_zero(p)
    } else {
        0
    }
}

/// Total committed cents across a finite sequence of presents `ps` for `buyer`.
pub open spec fn total_committed_cents(ps: Seq<Present>, buyer: UserId) -> nat
    decreases ps.len(),
{
    if ps.len() == 0 {
        0
    } else {
        total_committed_cents(ps.drop_last(), buyer) + committed_cents_of(ps.last(), buyer)
    }
}

/// Total purchased cents across a finite sequence of presents `ps` for `buyer`.
pub open spec fn total_purchased_cents(ps: Seq<Present>, buyer: UserId) -> nat
    decreases ps.len(),
{
    if ps.len() == 0 {
        0
    } else {
        total_purchased_cents(ps.drop_last(), buyer) + purchased_cents_of(ps.last(), buyer)
    }
}

/// Committed cents in a single bucket (`Some(sg)` or `None` for unassigned) for `buyer`.
pub open spec fn bucket_committed_cents(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    bucket: Option<SubgroupId>,
) -> nat
    decreases ps.len(),
{
    if ps.len() == 0 {
        0
    } else {
        let rest = bucket_committed_cents(s, ps.drop_last(), buyer, bucket);
        if present_bucket(s, ps.last()) == bucket {
            rest + committed_cents_of(ps.last(), buyer)
        } else {
            rest
        }
    }
}

/// Purchased cents in a single bucket (`Some(sg)` or `None` for unassigned) for `buyer`.
pub open spec fn bucket_purchased_cents(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    bucket: Option<SubgroupId>,
) -> nat
    decreases ps.len(),
{
    if ps.len() == 0 {
        0
    } else {
        let rest = bucket_purchased_cents(s, ps.drop_last(), buyer, bucket);
        if present_bucket(s, ps.last()) == bucket {
            rest + purchased_cents_of(ps.last(), buyer)
        } else {
            rest
        }
    }
}

/// Duplicate-free sequence of subgroup IDs.
pub open spec fn no_dup_subgroups(sgs: Seq<SubgroupId>) -> bool {
    forall|i: int, j: int|
        0 <= i < sgs.len() && 0 <= j < sgs.len() && i != j ==> sgs[i] != sgs[j]
}

/// Membership predicate for a sequence of subgroup IDs.
pub open spec fn seq_contains_sg(sgs: Seq<SubgroupId>, sg: SubgroupId) -> bool {
    exists|i: int| 0 <= i < sgs.len() && sgs[i] == sg
}

/// Sum of committed cents across all subgroup buckets listed in `sgs` for `buyer`.
pub open spec fn sum_subgroup_buckets_committed(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    sgs: Seq<SubgroupId>,
) -> nat
    decreases sgs.len(),
{
    if sgs.len() == 0 {
        0
    } else {
        sum_subgroup_buckets_committed(s, ps, buyer, sgs.drop_last())
            + bucket_committed_cents(s, ps, buyer, Some(sgs.last()))
    }
}

/// Sum of purchased cents across all subgroup buckets listed in `sgs` for `buyer`.
pub open spec fn sum_subgroup_buckets_purchased(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    sgs: Seq<SubgroupId>,
) -> nat
    decreases sgs.len(),
{
    if sgs.len() == 0 {
        0
    } else {
        sum_subgroup_buckets_purchased(s, ps, buyer, sgs.drop_last())
            + bucket_purchased_cents(s, ps, buyer, Some(sgs.last()))
    }
}

// ============================================================================
// 3. Global System Invariant
// ============================================================================

pub open spec fn wf_groups(s: SystemState) -> bool {
    forall|g_id: GroupId|
        #[trigger] s.groups.contains_key(g_id) ==> {
            let g = s.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        }
}

/// COPPA / GDPR Art. 8 minor data-minimization validity predicate.
pub open spec fn coppa_minor_valid(
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
) -> bool {
    is_minor ==> (!has_email && parental_consent_attested)
}

/// Deterministic canonical minimum `UserId` predicate on a set of users
/// (used for creator transfer during GDPR Art. 17 erasure).
pub open spec fn is_min_user(users: Set<UserId>, m: UserId) -> bool {
    users.contains(m) && (forall|x: UserId| #[trigger] users.contains(x) ==> m <= x)
}

/// Canonical minimum `UserId` in a non-empty `Set<UserId>`.
pub open spec fn min_user(users: Set<UserId>) -> UserId {
    choose|m: UserId| is_min_user(users, m)
}

pub proof fn lemma_u64_set_has_min_le(users: Set<UserId>, bound: u64)
    requires
        users.contains(bound),
    ensures
        exists|m: UserId| is_min_user(users, m) && m <= bound,
    decreases bound,
{
    if forall|x: UserId| #[trigger] users.contains(x) ==> bound <= x {
        assert(is_min_user(users, bound));
    } else {
        let smaller = choose|x: UserId| users.contains(x) && x < bound;
        lemma_u64_set_has_min_le(users, smaller);
    }
}

pub proof fn lemma_min_user_spec(users: Set<UserId>)
    requires
        !users.is_empty(),
    ensures
        is_min_user(users, min_user(users)),
        forall|m: UserId| is_min_user(users, m) ==> m == min_user(users),
{
    let w = choose|w: UserId| users.contains(w);
    lemma_u64_set_has_min_le(users, w);
    let m0 = min_user(users);
    assert(is_min_user(users, m0));
    assert forall|m: UserId| is_min_user(users, m) implies m == m0 by {
        assert(users.contains(m));
        assert(users.contains(m0));
        assert(m <= m0);
        assert(m0 <= m);
    }
}

pub open spec fn wf_managed_persons(s: SystemState) -> bool {
    forall|mp_id: ManagedPersonId|
        #[trigger] s.managed_persons.contains_key(mp_id) ==> {
            let mp = s.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s.groups.contains_key(mp.group_id)
            &&& s.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        }
}

pub open spec fn wf_subgroups(s: SystemState) -> bool {
    forall|sg_id: SubgroupId|
        #[trigger] s.subgroups.contains_key(sg_id) ==> {
            let sg = s.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s.managed_persons.contains_key(mp_id)
                        && s.managed_persons[mp_id].group_id == sg.group_id)
        }
}

/// Exclusive subgroup partition invariant:
/// - Within any group, an account member belongs to at most ONE subgroup.
/// - Globally (and per group), a managed person belongs to at most ONE subgroup.
pub open spec fn wf_subgroup_partition(s: SystemState) -> bool {
    &&& (forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
        s.subgroups.contains_key(sg1)
            && s.subgroups.contains_key(sg2)
            && s.subgroups[sg1].group_id == s.subgroups[sg2].group_id
            && #[trigger] s.subgroups[sg1].account_members.contains(u)
            && #[trigger] s.subgroups[sg2].account_members.contains(u)
            ==> sg1 == sg2)
    &&& (forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
        s.subgroups.contains_key(sg1)
            && s.subgroups.contains_key(sg2)
            && #[trigger] s.subgroups[sg1].managed_members.contains(mp_id)
            && #[trigger] s.subgroups[sg2].managed_members.contains(mp_id)
            ==> sg1 == sg2)
}

pub open spec fn wf_presents(s: SystemState) -> bool {
    forall|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id) ==> {
            let p = s.presents[p_id];
            &&& p.id == p_id
            &&& s.groups.contains_key(p.group_id)
            &&& s.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s.managed_persons.contains_key(mp_id)
                        && s.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s.subgroups.contains_key(sg_id)
                        && s.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s, p, buyer) && s.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        }
}

pub open spec fn wf_budgets(s: SystemState) -> bool {
    forall|key: (GroupId, UserId)|
        #[trigger] s.budgets.contains_key(key) ==> {
            let b = s.budgets[key];
            &&& b.owner == key.1
            &&& s.groups.contains_key(key.0)
            &&& s.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s.subgroups.contains_key(sg_id)
                        && s.subgroups[sg_id].group_id == key.0)
        }
}

#[verifier::opaque]
pub open spec fn wf_consents_map(consents: Map<UserId, ConsentRecord>) -> bool {
    forall|u: UserId|
        #[trigger] consents.contains_key(u) ==> {
            let c = consents[u];
            &&& c.necessary == true
            &&& (c.gpc_applied ==> (!c.preferences && !c.external_media))
        }
}

pub open spec fn wf_consents(s: SystemState) -> bool {
    wf_consents_map(s.consents)
}

/// Global well-formedness invariant `wf(s)` of the generalized gift-matching protocol.
pub open spec fn wf(s: SystemState) -> bool {
    &&& wf_groups(s)
    &&& wf_managed_persons(s)
    &&& wf_subgroups(s)
    &&& wf_subgroup_partition(s)
    &&& wf_presents(s)
    &&& wf_budgets(s)
    &&& wf_consents(s)
}

/// Relation characterizing two states identical everywhere except possibly
/// the `claimed_by` and `purchased` fields of present `p_id`.
pub open spec fn states_differ_only_in_claim_status(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
) -> bool {
    &&& s1.groups == s2.groups
    &&& s1.managed_persons == s2.managed_persons
    &&& s1.subgroups == s2.subgroups
    &&& s1.budgets == s2.budgets
    &&& s1.mail_prefs == s2.mail_prefs
    &&& s1.consents == s2.consents
    &&& s1.presents.dom() == s2.presents.dom()
    &&& s1.presents.contains_key(p_id)
    &&& (forall|q_id: PresentId|
        #[trigger] s1.presents.contains_key(q_id) && q_id != p_id
            ==> s1.presents[q_id] == s2.presents[q_id])
    &&& s1.presents[p_id].id == s2.presents[p_id].id
    &&& s1.presents[p_id].group_id == s2.presents[p_id].group_id
    &&& s1.presents[p_id].target == s2.presents[p_id].target
    &&& s1.presents[p_id].created_by == s2.presents[p_id].created_by
    &&& s1.presents[p_id].content_id == s2.presents[p_id].content_id
    &&& s1.presents[p_id].price_cents == s2.presents[p_id].price_cents
}

// ============================================================================
// 4. Projection & Read Access Functions (Privacy Filters)
// ============================================================================

/// Projects a present for `viewer`.
/// - Returns `None` if the present does not exist or `viewer` is not in the group.
/// - If `is_recipient(s, p, viewer)` (individual recipient OR member of target
///   subgroup), redacts `claimed_by` to `None` and `purchased` to `false`.
/// - Otherwise (any non-recipient group member, including ALL group members for
///   `ManagedPerson` presents), exposes exact `claimed_by` and `purchased`.
pub open spec fn project_present(
    s: SystemState,
    p_id: PresentId,
    viewer: UserId,
) -> Option<PresentView> {
    if !s.presents.contains_key(p_id) {
        None
    } else {
        let p = s.presents[p_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(viewer)
        {
            None
        } else if is_recipient(s, p, viewer) {
            Some(PresentView {
                id: p.id,
                target: p.target,
                created_by: p.created_by,
                content_id: p.content_id,
                price_cents: p.price_cents,
                claimed_by: None,
                purchased: false,
            })
        } else {
            Some(PresentView {
                id: p.id,
                target: p.target,
                created_by: p.created_by,
                content_id: p.content_id,
                price_cents: p.price_cents,
                claimed_by: p.claimed_by,
                purchased: p.purchased,
            })
        }
    }
}

/// My-Wishlist projection with optional per-admin reveal of own claim/purchase status.
/// - Returns `None` if the present/group does not exist, `viewer` is not a group member,
///   or `!is_recipient(s, p, viewer)`.
/// - When `viewer` IS a recipient (either personal `AccountUser(viewer)` OR member of
///   target `Subgroup(sg)`):
///   - If `can_reveal_own_claims(g, viewer)`, reveals `p.claimed_by` and `Some(p.purchased)`.
///   - Otherwise (non-admin OR hidden admin), strictly returns `None, None` (Surprise Shield).
pub open spec fn project_my_wishlist_item(
    s: SystemState,
    viewer: UserId,
    present_id: PresentId,
) -> Option<RecipientWishlistItemView> {
    if !s.presents.contains_key(present_id) {
        None
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(viewer)
            || !is_recipient(s, p, viewer)
        {
            None
        } else {
            let g = s.groups[p.group_id];
            if can_reveal_own_claims(g, viewer) {
                Some(RecipientWishlistItemView {
                    present_id,
                    revealed_claimed_by: p.claimed_by,
                    revealed_purchased: Some(p.purchased),
                })
            } else {
                Some(RecipientWishlistItemView {
                    present_id,
                    revealed_claimed_by: None,
                    revealed_purchased: None,
                })
            }
        }
    }
}

/// Private budget read accessor.
/// Returns `Some(plan)` ONLY when `viewer == owner`, `group_id` exists,
/// `owner` is a member of `group_id`, and a budget plan exists for `(group_id, owner)`.
pub open spec fn view_budget(
    s: SystemState,
    group_id: GroupId,
    owner: UserId,
    viewer: UserId,
) -> Option<BudgetPlan> {
    if viewer != owner {
        None
    } else if !s.groups.contains_key(group_id) || !s.groups[group_id].members.contains(owner) {
        None
    } else if s.budgets.contains_key((group_id, owner)) {
        Some(s.budgets[(group_id, owner)])
    } else {
        None
    }
}

/// Domain of managed persons belonging to `group_id`.
pub open spec fn group_managed_persons_dom(s: SystemState, group_id: GroupId) -> Set<ManagedPersonId> {
    s.managed_persons.dom().filter(
        |mp_id: ManagedPersonId| s.managed_persons[mp_id].group_id == group_id,
    )
}

/// Domain of subgroups belonging to `group_id`.
pub open spec fn group_subgroups_dom(s: SystemState, group_id: GroupId) -> Set<SubgroupId> {
    s.subgroups.dom().filter(|sg_id: SubgroupId| s.subgroups[sg_id].group_id == group_id)
}

/// Domain of presents belonging to `group_id`.
pub open spec fn group_presents_dom(s: SystemState, group_id: GroupId) -> Set<PresentId> {
    s.presents.dom().filter(|p_id: PresentId| s.presents[p_id].group_id == group_id)
}

/// Domain of presents in `group_id` claimed by `actor`.
pub open spec fn group_actor_claimed_presents_dom(
    s: SystemState,
    group_id: GroupId,
    actor: UserId,
) -> Set<PresentId> {
    s.presents.dom().filter(|p_id: PresentId| {
        let p = s.presents[p_id];
        p.group_id == group_id && p.claimed_by == Some(actor)
    })
}

/// Domain of presents in `group_id` claimed by someone OTHER than `actor` where
/// `!is_recipient(s, p, actor)` (strictly excluding claims on `actor`'s own
/// personal wishes AND `actor`'s own subgroup shared wishes).
pub open spec fn group_visible_other_claimed_presents_dom(
    s: SystemState,
    group_id: GroupId,
    actor: UserId,
) -> Set<PresentId> {
    s.presents.dom().filter(|p_id: PresentId| {
        let p = s.presents[p_id];
        p.group_id == group_id
            && !is_recipient(s, p, actor)
            && p.claimed_by.is_some()
            && p.claimed_by != Some(actor)
    })
}

/// Surprise-Shield-safe delete impact preview.
/// - Rejects non-existent group (`GroupNotFound`), non-member (`NotGroupMember`),
///   and non-creator (`Forbidden`).
/// - Counts claimed presents by others ONLY when `!is_recipient(s, p, actor)`,
///   never leaking claims on `actor`'s personal OR subgroup shared wishes.
pub open spec fn preview_delete_group(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
) -> Result<DeleteGroupPreview, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.groups[group_id].created_by != actor {
        Err(ProtocolError::Forbidden)
    } else {
        Ok(DeleteGroupPreview {
            member_count: s.groups[group_id].members.len(),
            managed_person_count: group_managed_persons_dom(s, group_id).len(),
            subgroup_count: group_subgroups_dom(s, group_id).len(),
            present_count: group_presents_dom(s, group_id).len(),
            actor_claimed_count: group_actor_claimed_presents_dom(s, group_id, actor).len(),
            visible_other_claimed_count:
                group_visible_other_claimed_presents_dom(s, group_id, actor).len(),
        })
    }
}

// ============================================================================
// 4b. Third-Party Email Notification & Delivery Log Specifications
// ============================================================================

/// Default mail preferences when a user has not explicitly customized settings
/// (all email notifications enabled).
pub open spec fn default_mail_preferences() -> MailPreferences {
    MailPreferences {
        all_emails_enabled: true,
        notify_invites_and_membership: true,
        notify_wishlist_updates: true,
        notify_gift_coordination: true,
        notify_circle_lifecycle: true,
    }
}

/// Effective mail preferences for `user`, defaulting to all-enabled when absent.
pub open spec fn user_mail_prefs(s: SystemState, user: UserId) -> MailPreferences {
    if s.mail_prefs.contains_key(user) {
        s.mail_prefs[user]
    } else {
        default_mail_preferences()
    }
}

/// Category preference flag governing an email event kind.
/// Explicit self-initiated actions (`ShoppingListSummary`, `TestEmail`) are never
/// delivered as automatic background notifications.
pub open spec fn mail_event_category_enabled(
    prefs: MailPreferences,
    kind: MailEventKind,
) -> bool {
    match kind {
        MailEventKind::CircleInvite | MailEventKind::MemberJoined => {
            prefs.notify_invites_and_membership
        }
        MailEventKind::WishAdded | MailEventKind::WishlistReminder => {
            prefs.notify_wishlist_updates
        }
        MailEventKind::ClaimedWishEdited
        | MailEventKind::ClaimedWishRemoved
        | MailEventKind::ClaimReleased => prefs.notify_gift_coordination,
        MailEventKind::GroupDeleted => prefs.notify_circle_lifecycle,
        MailEventKind::ShoppingListSummary | MailEventKind::TestEmail => false,
    }
}

/// Determines whether an automatic notification of `kind` should be delivered
/// under `prefs` (requires master toggle AND event category flag).
pub open spec fn should_deliver_auto_mail(
    prefs: MailPreferences,
    kind: MailEventKind,
) -> bool {
    prefs.all_emails_enabled && mail_event_category_enabled(prefs, kind)
}

/// Identifies mail event kinds whose payload or existence reveals claim/buyer state.
pub open spec fn kind_reveals_claim_info(kind: MailEventKind) -> bool {
    match kind {
        MailEventKind::ClaimedWishEdited
        | MailEventKind::ClaimedWishRemoved
        | MailEventKind::ClaimReleased
        | MailEventKind::ShoppingListSummary => true,
        MailEventKind::CircleInvite
        | MailEventKind::WishlistReminder
        | MailEventKind::TestEmail
        | MailEventKind::MemberJoined
        | MailEventKind::WishAdded
        | MailEventKind::GroupDeleted => false,
    }
}

/// Computes the exact set of email recipients for a present-scoped automatic event:
/// - `ClaimedWishEdited` / `ClaimedWishRemoved`: `{ buyer }` iff
///   `p.claimed_by == Some(buyer)`, `buyer != actor`, `!is_recipient(s, p, buyer)`,
///   `buyer` is a group member, and `should_deliver_auto_mail(prefs(buyer), kind)`.
/// - `ClaimReleased`: all group members `u` such that `u != actor`,
///   `!is_recipient(s, p, u)`, and `should_deliver_auto_mail(prefs(u), kind)`.
/// - `WishAdded`: all group members `u` such that `u != actor` and
///   `should_deliver_auto_mail(prefs(u), kind)`.
pub open spec fn mail_recipients_for_present_event(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    kind: MailEventKind,
) -> Set<UserId> {
    if !s.presents.contains_key(present_id) {
        Set::empty()
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id) {
            Set::empty()
        } else {
            let members = s.groups[p.group_id].members;
            match kind {
                MailEventKind::ClaimedWishEdited | MailEventKind::ClaimedWishRemoved => {
                    match p.claimed_by {
                        Some(buyer) => {
                            if buyer != actor
                                && !is_recipient(s, p, buyer)
                                && members.contains(buyer)
                                && should_deliver_auto_mail(user_mail_prefs(s, buyer), kind)
                            {
                                Set::empty().insert(buyer)
                            } else {
                                Set::empty()
                            }
                        }
                        None => Set::empty(),
                    }
                }
                MailEventKind::ClaimReleased => {
                    members.filter(|u: UserId|
                        u != actor
                            && !is_recipient(s, p, u)
                            && should_deliver_auto_mail(user_mail_prefs(s, u), kind)
                    )
                }
                MailEventKind::WishAdded => {
                    members.filter(|u: UserId|
                        u != actor && should_deliver_auto_mail(user_mail_prefs(s, u), kind)
                    )
                }
                MailEventKind::CircleInvite
                | MailEventKind::ShoppingListSummary
                | MailEventKind::WishlistReminder
                | MailEventKind::TestEmail
                | MailEventKind::MemberJoined
                | MailEventKind::GroupDeleted => Set::empty(),
            }
        }
    }
}

/// Computes the exact set of email recipients for a group-scoped automatic event:
/// - `MemberJoined`: `{ g.created_by }` (the circle organizer) iff
///   `g.created_by != actor`, `g.members.contains(g.created_by)`, and
///   `should_deliver_auto_mail(user_mail_prefs(s, g.created_by), MailEventKind::MemberJoined)`
///   (matches production `src/domain/rules.rs::select_mail_recipients_for_group_event`).
/// - `GroupDeleted`: all group members `u` such that `u != actor` and
///   `should_deliver_auto_mail(user_mail_prefs(s, u), MailEventKind::GroupDeleted)`.
pub open spec fn mail_recipients_for_group_event(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    kind: MailEventKind,
) -> Set<UserId> {
    if !s.groups.contains_key(group_id) {
        Set::empty()
    } else {
        let g = s.groups[group_id];
        match kind {
            MailEventKind::MemberJoined => {
                if g.created_by != actor
                    && g.members.contains(g.created_by)
                    && should_deliver_auto_mail(
                        user_mail_prefs(s, g.created_by),
                        MailEventKind::MemberJoined,
                    )
                {
                    Set::empty().insert(g.created_by)
                } else {
                    Set::empty()
                }
            }
            MailEventKind::GroupDeleted => {
                g.members.filter(|u: UserId|
                    u != actor && should_deliver_auto_mail(user_mail_prefs(s, u), kind)
                )
            }
            MailEventKind::CircleInvite
            | MailEventKind::ShoppingListSummary
            | MailEventKind::WishlistReminder
            | MailEventKind::TestEmail
            | MailEventKind::WishAdded
            | MailEventKind::ClaimedWishEdited
            | MailEventKind::ClaimedWishRemoved
            | MailEventKind::ClaimReleased => Set::empty(),
        }
    }
}

/// Projects the mail delivery log strictly to entries owned by `viewer`.
pub open spec fn personal_mail_log_view(
    logs: Seq<MailDeliveryLogEntry>,
    viewer: UserId,
) -> Seq<MailDeliveryLogEntry>
    decreases logs.len(),
{
    if logs.len() == 0 {
        Seq::empty()
    } else {
        let prefix = personal_mail_log_view(logs.drop_last(), viewer);
        if logs.last().owner == viewer {
            prefix.push(logs.last())
        } else {
            prefix
        }
    }
}

/// Emits mail delivery log entries for a present event across `candidate_users`.
/// Every emitted entry has `owner` strictly in `mail_recipients_for_present_event(...)`
/// (NEVER the actor, and for claim-sensitive events NEVER any personal or subgroup recipient).
pub open spec fn emit_present_event_mail_logs(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    kind: MailEventKind,
    candidate_users: Seq<UserId>,
) -> Seq<MailDeliveryLogEntry>
    decreases candidate_users.len(),
{
    if !s.presents.contains_key(present_id) || candidate_users.len() == 0 {
        Seq::empty()
    } else {
        let prefix = emit_present_event_mail_logs(
            s,
            actor,
            present_id,
            kind,
            candidate_users.drop_last(),
        );
        let u = candidate_users.last();
        if mail_recipients_for_present_event(s, actor, present_id, kind).contains(u) {
            prefix.push(MailDeliveryLogEntry {
                owner: u,
                group_id: s.presents[present_id].group_id,
                kind,
                reveals_claim_info: kind_reveals_claim_info(kind),
                subject_present: Some(present_id),
            })
        } else {
            prefix
        }
    }
}

/// Set of presents in `group_id` included in `actor`'s self-only shopping list email:
/// strictly presents claimed by `actor`.
pub open spec fn shopping_list_mail_presents(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
) -> Set<PresentId> {
    s.presents.dom().filter(|p_id: PresentId| {
        let p = s.presents[p_id];
        p.group_id == group_id && p.claimed_by == Some(actor)
    })
}

/// Builds a self-only shopping list summary email addressed strictly to `actor`.
pub open spec fn build_shopping_list_mail(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
) -> Result<ShoppingListMail, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else {
        Ok(ShoppingListMail {
            recipient: actor,
            group_id,
            included_presents: shopping_list_mail_presents(s, actor, group_id),
            log_entry: MailDeliveryLogEntry {
                owner: actor,
                group_id,
                kind: MailEventKind::ShoppingListSummary,
                reveals_claim_info: true,
                subject_present: None,
            },
        })
    }
}

// ============================================================================
// 4c. Multi-Country Compliance Projections: Consent/GPC & GDPR Art. 15/20 DSAR
// ============================================================================

/// Default-deny privacy consent record: only `necessary` is allowed; all optional
/// categories (`preferences`, `external_media`) are strictly denied.
pub open spec fn default_consent() -> ConsentRecord {
    ConsentRecord {
        necessary: true,
        preferences: false,
        external_media: false,
        gpc_applied: false,
        expires_at: 0,
    }
}

/// Evaluates a user's effective consent at timestamp `now`:
/// - Absent consent record -> `default_consent()` (default-deny).
/// - Expired consent record (`now >= rec.expires_at`) -> `default_consent()` (default-deny).
/// - Active unexpired consent record -> `rec`.
pub open spec fn effective_consent(s: SystemState, user: UserId, now: nat) -> ConsentRecord {
    if !s.consents.contains_key(user) {
        default_consent()
    } else {
        let rec = s.consents[user];
        if now >= rec.expires_at {
            default_consent()
        } else {
            rec
        }
    }
}

/// Whether non-essential preference storage is permitted for `user` at time `now`.
pub open spec fn consent_allows_preferences(s: SystemState, user: UserId, now: nat) -> bool {
    effective_consent(s, user, now).preferences
}

/// Whether external media loading is permitted for `user` at time `now`.
pub open spec fn consent_allows_external_media(s: SystemState, user: UserId, now: nat) -> bool {
    effective_consent(s, user, now).external_media
}

/// Private consent read accessor: returns `Some(rec)` ONLY when `viewer == owner`.
pub open spec fn view_consent(
    s: SystemState,
    owner: UserId,
    viewer: UserId,
) -> Option<ConsentRecord> {
    if viewer != owner {
        None
    } else if s.consents.contains_key(owner) {
        Some(s.consents[owner])
    } else {
        None
    }
}

/// GDPR Art. 15 & Art. 20 portable user data export projection.
/// Exports strictly `actor`'s own profile identity, consent record, mail preferences,
/// group memberships/roles, private budgets, own claims, and own wishes (both personal
/// `AccountUser(actor)` and shared `Subgroup(sg)` wishes).
///
/// Unconditionally enforces GDPR Art. 15(4) (third-party buyer rights/freedoms):
/// `my_wishes` ALWAYS uses `project_present(s, p_id, actor)` (NEVER `project_my_wishlist_item`),
/// so claim/purchase status on `actor`'s own wishes is ALWAYS redacted (`claimed_by: None`,
/// `purchased: false`) even when `actor` is an admin with `admin_reveal_own_claims` enabled!
#[verifier::opaque]
pub open spec fn export_user_data(s: SystemState, actor: UserId) -> UserDataExportView {
    UserDataExportView {
        owner: actor,
        consent: view_consent(s, actor, actor),
        mail_prefs: user_mail_prefs(s, actor),
        group_memberships: Map::new(
            s.groups.dom().filter(|g_id: GroupId| s.groups[g_id].members.contains(actor)),
            |g_id: GroupId| {
                let g = s.groups[g_id];
                ExportedGroupMembership {
                    group_id: g_id,
                    is_creator: g.created_by == actor,
                    is_admin: is_group_admin(g, actor),
                    reveal_own_claims_enabled: can_reveal_own_claims(g, actor),
                }
            },
        ),
        private_budgets: Map::new(
            s.groups.dom().filter(|g_id: GroupId| view_budget(s, g_id, actor, actor).is_some()),
            |g_id: GroupId| view_budget(s, g_id, actor, actor).unwrap(),
        ),
        own_claims: Map::new(
            s.presents.dom().filter(
                |p_id: PresentId|
                    s.presents[p_id].claimed_by == Some(actor)
                        && project_present(s, p_id, actor).is_some(),
            ),
            |p_id: PresentId| project_present(s, p_id, actor).unwrap(),
        ),
        my_wishes: Map::new(
            s.presents.dom().filter(
                |p_id: PresentId|
                    is_recipient(s, s.presents[p_id], actor)
                        && project_present(s, p_id, actor).is_some(),
            ),
            |p_id: PresentId| project_present(s, p_id, actor).unwrap(),
        ),
    }
}

// ============================================================================
// 5. Specification State Transitions
// ============================================================================

pub open spec fn init_state() -> SystemState {
    SystemState {
        groups: Map::empty(),
        managed_persons: Map::empty(),
        subgroups: Map::empty(),
        presents: Map::empty(),
        budgets: Map::empty(),
        mail_prefs: Map::empty(),
        consents: Map::empty(),
    }
}

pub open spec fn create_group(
    s: SystemState,
    group_id: GroupId,
    creator: UserId,
) -> Result<SystemState, ProtocolError> {
    if s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupAlreadyExists)
    } else {
        let g = Group {
            id: group_id,
            created_by: creator,
            members: Set::empty().insert(creator),
            admins: Set::empty().insert(creator),
            admin_reveal_own_claims: Set::empty(),
        };
        Ok(SystemState {
            groups: s.groups.insert(group_id, g),
            ..s
        })
    }
}

pub open spec fn join_group(
    s: SystemState,
    group_id: GroupId,
    user: UserId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let old_g = s.groups[group_id];
        let new_g = Group {
            id: old_g.id,
            created_by: old_g.created_by,
            members: old_g.members.insert(user),
            admins: old_g.admins,
            admin_reveal_own_claims: old_g.admin_reveal_own_claims,
        };
        Ok(SystemState {
            groups: s.groups.insert(group_id, new_g),
            ..s
        })
    }
}

/// Safe atomic group deletion.
/// - Checks `GroupNotFound`, `NotGroupMember`, and `Forbidden` (`created_by != actor`).
/// - Atomically removes `group_id` from `groups` and removes all `managed_persons`,
///   `subgroups`, `presents`, and `budgets` belonging to `group_id`, leaving every
///   other group completely untouched.
pub open spec fn delete_group(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.groups[group_id].created_by != actor {
        Err(ProtocolError::Forbidden)
    } else {
        let keep_mps = s.managed_persons.dom().filter(
            |mp_id: ManagedPersonId| s.managed_persons[mp_id].group_id != group_id,
        );
        let keep_sgs = s.subgroups.dom().filter(
            |sg_id: SubgroupId| s.subgroups[sg_id].group_id != group_id,
        );
        let keep_ps = s.presents.dom().filter(
            |p_id: PresentId| s.presents[p_id].group_id != group_id,
        );
        let keep_bs = s.budgets.dom().filter(
            |key: (GroupId, UserId)| key.0 != group_id,
        );
        Ok(SystemState {
            groups: s.groups.remove(group_id),
            managed_persons: s.managed_persons.restrict(keep_mps),
            subgroups: s.subgroups.restrict(keep_sgs),
            presents: s.presents.restrict(keep_ps),
            budgets: s.budgets.restrict(keep_bs),
            mail_prefs: s.mail_prefs,
            consents: s.consents,
        })
    }
}

pub open spec fn create_managed_person(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonAlreadyExists)
    } else if !coppa_minor_valid(is_minor, has_email, parental_consent_attested) {
        Err(ProtocolError::MinorPolicyViolation)
    } else {
        let mp = ManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
            is_minor,
            has_email,
            parental_consent_attested,
        };
        Ok(SystemState {
            managed_persons: s.managed_persons.insert(mp_id, mp),
            ..s
        })
    }
}

/// Updates COPPA / GDPR Art. 8 minor metadata for an existing managed person.
/// Rejects any minor (`is_minor == true`) unless `!has_email && parental_consent_attested`.
pub open spec fn update_managed_person(
    s: SystemState,
    actor: UserId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonNotFound)
    } else {
        let old_mp = s.managed_persons[mp_id];
        if !s.groups.contains_key(old_mp.group_id)
            || !s.groups[old_mp.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if !coppa_minor_valid(is_minor, has_email, parental_consent_attested) {
            Err(ProtocolError::MinorPolicyViolation)
        } else {
            let new_mp = ManagedPerson {
                is_minor,
                has_email,
                parental_consent_attested,
                ..old_mp
            };
            Ok(SystemState {
                managed_persons: s.managed_persons.insert(mp_id, new_mp),
                ..s
            })
        }
    }
}

pub open spec fn create_subgroup(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupAlreadyExists)
    } else {
        let sg = Subgroup {
            id: sg_id,
            group_id,
            account_members: Set::empty(),
            managed_members: Set::empty(),
        };
        Ok(SystemState {
            subgroups: s.subgroups.insert(sg_id, sg),
            ..s
        })
    }
}

/// Assigns an `AccountUser` to `Subgroup(sg_id)` within `group_id`.
/// Enforces:
/// 1. Oracle-resistance guard: if `actor != user` and `actor` is already a member of
///    `sg_id`, rejects with `Err(SelfActionForbidden)` BEFORE inspecting active claims,
///    preventing subgroup recipients from probing who claimed a subgroup gift.
/// 2. Exclusive subgroup partition (rejects if `user` is already in another subgroup of `group_id`).
/// 3. Active-claim conflict prevention (rejects with `Err(ActiveClaimConflict)` if `user`
///    currently holds an active claim on any present targeting `Subgroup(sg_id)`).
pub open spec fn assign_member_to_subgroup(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    user: UserId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if !s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupNotFound)
    } else if s.subgroups[sg_id].group_id != group_id {
        Err(ProtocolError::SubgroupWrongGroup)
    } else if !s.groups[group_id].members.contains(user) {
        Err(ProtocolError::TargetNotInGroup)
    } else if actor != user && s.subgroups[sg_id].account_members.contains(actor) {
        Err(ProtocolError::SelfActionForbidden)
    } else if exists|other_sg: SubgroupId|
        #[trigger] s.subgroups.contains_key(other_sg)
            && other_sg != sg_id
            && s.subgroups[other_sg].group_id == group_id
            && s.subgroups[other_sg].account_members.contains(user)
    {
        Err(ProtocolError::MemberAlreadyInSubgroup)
    } else if has_active_claim_on_subgroup(s, user, sg_id) {
        Err(ProtocolError::ActiveClaimConflict)
    } else {
        let old_sg = s.subgroups[sg_id];
        let new_sg = Subgroup {
            account_members: old_sg.account_members.insert(user),
            ..old_sg
        };
        Ok(SystemState {
            subgroups: s.subgroups.insert(sg_id, new_sg),
            ..s
        })
    }
}

pub open spec fn unassign_member_from_subgroup(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    user: UserId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if !s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupNotFound)
    } else if s.subgroups[sg_id].group_id != group_id {
        Err(ProtocolError::SubgroupWrongGroup)
    } else {
        let old_sg = s.subgroups[sg_id];
        let new_sg = Subgroup {
            account_members: old_sg.account_members.remove(user),
            ..old_sg
        };
        Ok(SystemState {
            subgroups: s.subgroups.insert(sg_id, new_sg),
            ..s
        })
    }
}

pub open spec fn assign_managed_person_to_subgroup(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    mp_id: ManagedPersonId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if !s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupNotFound)
    } else if s.subgroups[sg_id].group_id != group_id {
        Err(ProtocolError::SubgroupWrongGroup)
    } else if !s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonNotFound)
    } else if s.managed_persons[mp_id].group_id != group_id {
        Err(ProtocolError::TargetNotInGroup)
    } else if exists|other_sg: SubgroupId|
        #[trigger] s.subgroups.contains_key(other_sg)
            && other_sg != sg_id
            && s.subgroups[other_sg].managed_members.contains(mp_id)
    {
        Err(ProtocolError::ManagedPersonAlreadyInSubgroup)
    } else {
        let old_sg = s.subgroups[sg_id];
        let new_sg = Subgroup {
            managed_members: old_sg.managed_members.insert(mp_id),
            ..old_sg
        };
        Ok(SystemState {
            subgroups: s.subgroups.insert(sg_id, new_sg),
            ..s
        })
    }
}

pub open spec fn unassign_managed_person_from_subgroup(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    mp_id: ManagedPersonId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if !s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupNotFound)
    } else if s.subgroups[sg_id].group_id != group_id {
        Err(ProtocolError::SubgroupWrongGroup)
    } else {
        let old_sg = s.subgroups[sg_id];
        let new_sg = Subgroup {
            managed_members: old_sg.managed_members.remove(mp_id),
            ..old_sg
        };
        Ok(SystemState {
            subgroups: s.subgroups.insert(sg_id, new_sg),
            ..s
        })
    }
}

pub open spec fn add_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    target: RecipientTarget,
    content_id: ContentId,
    price_cents: Option<nat>,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentAlreadyExists)
    } else if !valid_price(price_cents) {
        Err(ProtocolError::PriceExceedsMax)
    } else {
        match target {
            RecipientTarget::AccountUser(u) => {
                if actor != u {
                    Err(ProtocolError::NotRecipient)
                } else {
                    let p = Present {
                        id: present_id,
                        group_id,
                        target,
                        created_by: actor,
                        content_id,
                        price_cents,
                        claimed_by: None,
                        purchased: false,
                    };
                    Ok(SystemState {
                        presents: s.presents.insert(present_id, p),
                        ..s
                    })
                }
            }
            RecipientTarget::ManagedPerson(mp_id) => {
                if !s.managed_persons.contains_key(mp_id)
                    || s.managed_persons[mp_id].group_id != group_id
                {
                    Err(ProtocolError::TargetNotInGroup)
                } else {
                    let p = Present {
                        id: present_id,
                        group_id,
                        target,
                        created_by: actor,
                        content_id,
                        price_cents,
                        claimed_by: None,
                        purchased: false,
                    };
                    Ok(SystemState {
                        presents: s.presents.insert(present_id, p),
                        ..s
                    })
                }
            }
            RecipientTarget::Subgroup(sg_id) => {
                if !s.subgroups.contains_key(sg_id)
                    || s.subgroups[sg_id].group_id != group_id
                {
                    Err(ProtocolError::TargetNotInGroup)
                } else {
                    let p = Present {
                        id: present_id,
                        group_id,
                        target,
                        created_by: actor,
                        content_id,
                        price_cents,
                        claimed_by: None,
                        purchased: false,
                    };
                    Ok(SystemState {
                        presents: s.presents.insert(present_id, p),
                        ..s
                    })
                }
            }
        }
    }
}

pub open spec fn edit_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    new_content_id: ContentId,
    new_price_cents: Option<nat>,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if !can_manage_present(s, p, actor) {
            Err(ProtocolError::NotRecipient)
        } else if !valid_price(new_price_cents) {
            Err(ProtocolError::PriceExceedsMax)
        } else {
            let p_new = Present {
                content_id: new_content_id,
                price_cents: new_price_cents,
                ..p
            };
            Ok(SystemState {
                presents: s.presents.insert(present_id, p_new),
                ..s
            })
        }
    }
}

pub open spec fn remove_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if !can_manage_present(s, p, actor) {
            Err(ProtocolError::NotRecipient)
        } else {
            Ok(SystemState {
                presents: s.presents.remove(present_id),
                ..s
            })
        }
    }
}

/// Note the check ordering: membership is checked first, then `is_recipient(s, p, actor)`
/// (`SelfActionForbidden`) is checked BEFORE inspecting `p.claimed_by`.
/// This eliminates any timing/error oracle for BOTH individual and subgroup recipients.
pub open spec fn claim_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if is_recipient(s, p, actor) {
            Err(ProtocolError::SelfActionForbidden)
        } else if p.claimed_by.is_some() {
            Err(ProtocolError::AlreadyClaimed)
        } else {
            let p_new = Present {
                claimed_by: Some(actor),
                purchased: false,
                ..p
            };
            Ok(SystemState {
                presents: s.presents.insert(present_id, p_new),
                ..s
            })
        }
    }
}

pub open spec fn unclaim_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if is_recipient(s, p, actor) {
            Err(ProtocolError::SelfActionForbidden)
        } else if p.claimed_by != Some(actor) {
            Err(ProtocolError::NotClaimedByActor)
        } else {
            let p_new = Present {
                claimed_by: None,
                purchased: false,
                ..p
            };
            Ok(SystemState {
                presents: s.presents.insert(present_id, p_new),
                ..s
            })
        }
    }
}

pub open spec fn mark_purchased(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    purchased: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.contains_key(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.contains_key(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if is_recipient(s, p, actor) {
            Err(ProtocolError::SelfActionForbidden)
        } else if p.claimed_by != Some(actor) {
            Err(ProtocolError::NotClaimedByActor)
        } else {
            let p_new = Present {
                purchased,
                ..p
            };
            Ok(SystemState {
                presents: s.presents.insert(present_id, p_new),
                ..s
            })
        }
    }
}

pub open spec fn set_total_budget(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    owner: UserId,
    total_budget: Option<nat>,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if actor != owner {
        Err(ProtocolError::NotBudgetOwner)
    } else {
        let key = (group_id, owner);
        let plan = if s.budgets.contains_key(key) {
            BudgetPlan {
                total_budget,
                ..s.budgets[key]
            }
        } else {
            BudgetPlan {
                owner,
                total_budget,
                subgroup_budgets: Map::empty(),
            }
        };
        Ok(SystemState {
            budgets: s.budgets.insert(key, plan),
            ..s
        })
    }
}

pub open spec fn set_subgroup_budget(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    owner: UserId,
    sg_id: SubgroupId,
    limit_cents: nat,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if actor != owner {
        Err(ProtocolError::NotBudgetOwner)
    } else if !s.subgroups.contains_key(sg_id) {
        Err(ProtocolError::SubgroupNotFound)
    } else if s.subgroups[sg_id].group_id != group_id {
        Err(ProtocolError::SubgroupWrongGroup)
    } else {
        let key = (group_id, owner);
        let plan = if s.budgets.contains_key(key) {
            let old_plan = s.budgets[key];
            BudgetPlan {
                subgroup_budgets: old_plan.subgroup_budgets.insert(sg_id, limit_cents),
                ..old_plan
            }
        } else {
            BudgetPlan {
                owner,
                total_budget: None,
                subgroup_budgets: Map::empty().insert(sg_id, limit_cents),
            }
        };
        Ok(SystemState {
            budgets: s.budgets.insert(key, plan),
            ..s
        })
    }
}

/// Updates a user's per-account third-party email preferences.
pub open spec fn set_mail_preferences(
    s: SystemState,
    user: UserId,
    prefs: MailPreferences,
) -> Result<SystemState, ProtocolError> {
    Ok(SystemState {
        mail_prefs: s.mail_prefs.insert(user, prefs),
        ..s
    })
}

/// Models best-effort mail dispatch on `edit_present`:
/// Returns `(domain_result, mail_dispatch_outcome)` where external provider success,
/// skip, or failure NEVER alters `domain_result`.
pub open spec fn edit_present_with_best_effort_mail(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    new_content_id: ContentId,
    new_price_cents: Option<nat>,
    provider_outcome: MailDispatchOutcome,
) -> (Result<SystemState, ProtocolError>, MailDispatchOutcome) {
    let domain_result = edit_present(s, actor, present_id, new_content_id, new_price_cents);
    let outcome = match domain_result {
        Ok(_) => {
            let recipients = mail_recipients_for_present_event(
                s,
                actor,
                present_id,
                MailEventKind::ClaimedWishEdited,
            );
            if recipients =~= Set::empty() {
                MailDispatchOutcome::Skipped
            } else {
                provider_outcome
            }
        }
        Err(_) => MailDispatchOutcome::Skipped,
    };
    (domain_result, outcome)
}

/// Models best-effort mail dispatch on `remove_present` (`delete_present`):
/// Returns `(domain_result, mail_dispatch_outcome)` where external provider success,
/// skip, or failure NEVER alters `domain_result`.
pub open spec fn remove_present_with_best_effort_mail(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    provider_outcome: MailDispatchOutcome,
) -> (Result<SystemState, ProtocolError>, MailDispatchOutcome) {
    let domain_result = remove_present(s, actor, present_id);
    let outcome = match domain_result {
        Ok(_) => {
            let recipients = mail_recipients_for_present_event(
                s,
                actor,
                present_id,
                MailEventKind::ClaimedWishRemoved,
            );
            if recipients =~= Set::empty() {
                MailDispatchOutcome::Skipped
            } else {
                provider_outcome
            }
        }
        Err(_) => MailDispatchOutcome::Skipped,
    };
    (domain_result, outcome)
}

/// Promotes or demotes a group member's admin role.
/// - Requires `actor` to be an active group admin (`GroupNotFound` / `NotGroupMember` / `Forbidden`).
/// - Requires `target` to be a member of `group_id` (`NotGroupMember`).
/// - Rejects demoting the group creator (`Forbidden`).
/// - Promoting (`make_admin == true`) adds `target` to `admins` WITHOUT touching
///   `admin_reveal_own_claims` (Surprise Shield stays hidden by default for newly promoted admins).
/// - Demoting (`make_admin == false`) atomically removes `target` from BOTH `admins`
///   AND `admin_reveal_own_claims`.
pub open spec fn set_member_admin(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    target: UserId,
    make_admin: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let g = s.groups[group_id];
        if !g.members.contains(actor) {
            Err(ProtocolError::NotGroupMember)
        } else if !is_group_admin(g, actor) {
            Err(ProtocolError::Forbidden)
        } else if !g.members.contains(target) {
            Err(ProtocolError::NotGroupMember)
        } else if !make_admin && target == g.created_by {
            Err(ProtocolError::Forbidden)
        } else if make_admin {
            let new_g = Group {
                admins: g.admins.insert(target),
                ..g
            };
            Ok(SystemState {
                groups: s.groups.insert(group_id, new_g),
                ..s
            })
        } else {
            let new_g = Group {
                admins: g.admins.remove(target),
                admin_reveal_own_claims: g.admin_reveal_own_claims.remove(target),
                ..g
            };
            Ok(SystemState {
                groups: s.groups.insert(group_id, new_g),
                ..s
            })
        }
    }
}

/// Toggles an active group admin's personal Surprise Shield reveal setting in `group_id`.
/// - Fails with `GroupNotFound` / `NotGroupMember` / `Forbidden` unless `is_group_admin(g, actor)`.
/// - Mutates ONLY `actor`'s membership in `g.admin_reveal_own_claims` for `group_id`.
pub open spec fn set_admin_reveal_own_claims(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    reveal: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let g = s.groups[group_id];
        if !g.members.contains(actor) {
            Err(ProtocolError::NotGroupMember)
        } else if !is_group_admin(g, actor) {
            Err(ProtocolError::Forbidden)
        } else {
            let new_reveal = if reveal {
                g.admin_reveal_own_claims.insert(actor)
            } else {
                g.admin_reveal_own_claims.remove(actor)
            };
            let new_g = Group {
                admin_reveal_own_claims: new_reveal,
                ..g
            };
            Ok(SystemState {
                groups: s.groups.insert(group_id, new_g),
                ..s
            })
        }
    }
}

/// Admin-authorized direct member addition to `group_id`.
/// - Fails unless `is_group_admin(g, actor)`.
/// - Adds `new_member` to `g.members` only (never auto-promotes to admin or enables reveal).
pub open spec fn admin_add_member(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    new_member: UserId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let g = s.groups[group_id];
        if !g.members.contains(actor) {
            Err(ProtocolError::NotGroupMember)
        } else if !is_group_admin(g, actor) {
            Err(ProtocolError::Forbidden)
        } else {
            let new_g = Group {
                members: g.members.insert(new_member),
                ..g
            };
            Ok(SystemState {
                groups: s.groups.insert(group_id, new_g),
                ..s
            })
        }
    }
}

/// Admin-authorized wishlist item creation on behalf of an existing group member `target_user`.
/// - Fails unless `is_group_admin(g, actor)`, `g.members.contains(target_user)`,
///   `!s.presents.contains_key(present_id)`, and `valid_price(price_cents)`.
/// - Inserts an unclaimed, unpurchased present targeting `RecipientTarget::AccountUser(target_user)`.
pub open spec fn admin_add_present_for_member(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    target_user: UserId,
    content_id: ContentId,
    price_cents: Option<nat>,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let g = s.groups[group_id];
        if !g.members.contains(actor) {
            Err(ProtocolError::NotGroupMember)
        } else if !is_group_admin(g, actor) {
            Err(ProtocolError::Forbidden)
        } else if !g.members.contains(target_user) {
            Err(ProtocolError::TargetNotInGroup)
        } else if s.presents.contains_key(present_id) {
            Err(ProtocolError::PresentAlreadyExists)
        } else if !valid_price(price_cents) {
            Err(ProtocolError::PriceExceedsMax)
        } else {
            let p = Present {
                id: present_id,
                group_id,
                target: RecipientTarget::AccountUser(target_user),
                created_by: actor,
                content_id,
                price_cents,
                claimed_by: None,
                purchased: false,
            };
            Ok(SystemState {
                presents: s.presents.insert(present_id, p),
                ..s
            })
        }
    }
}

/// Records a user's privacy consent with a 180-day TTL (`now + CONSENT_TTL_SECONDS`).
/// Whenever `gpc_signal == true` (`Sec-GPC: 1` / `navigator.globalPrivacyControl`),
/// unconditionally forces `preferences = false`, `external_media = false`, and
/// `gpc_applied = true` regardless of requested flags.
pub open spec fn record_consent(
    s: SystemState,
    actor: UserId,
    req_preferences: bool,
    req_external_media: bool,
    gpc_signal: bool,
    now: nat,
) -> Result<SystemState, ProtocolError> {
    let rec = if gpc_signal {
        ConsentRecord {
            necessary: true,
            preferences: false,
            external_media: false,
            gpc_applied: true,
            expires_at: now + (CONSENT_TTL_SECONDS as nat),
        }
    } else {
        ConsentRecord {
            necessary: true,
            preferences: req_preferences,
            external_media: req_external_media,
            gpc_applied: false,
            expires_at: now + (CONSENT_TTL_SECONDS as nat),
        }
    };
    Ok(SystemState {
        consents: s.consents.insert(actor, rec),
        ..s
    })
}

/// Set of groups that survive GDPR Art. 17 erasure of `actor` (at least one
/// member other than `actor` remains).
#[verifier::opaque]
pub open spec fn surviving_groups_after_erasure(s: SystemState, actor: UserId) -> Set<GroupId> {
    s.groups.dom().filter(|g_id: GroupId| !s.groups[g_id].members.remove(actor).is_empty())
}

/// Deterministic surviving creator for a surviving group `g` after erasing `actor`:
/// - If `g.created_by != actor`, keeps `g.created_by`.
/// - Else if any admin remains in `g.admins.remove(actor)`, transfers to the minimum remaining admin.
/// - Else transfers to the minimum remaining member in `g.members.remove(actor)` (and promotes to admin).
#[verifier::opaque]
pub open spec fn erased_group_new_creator(g: Group, actor: UserId) -> UserId {
    if g.created_by != actor {
        g.created_by
    } else if !g.admins.remove(actor).is_empty() {
        min_user(g.admins.remove(actor))
    } else {
        min_user(g.members.remove(actor))
    }
}

/// GDPR Art. 17 complete account erasure (`erase_user_account`):
/// - Deletes `actor` from `consents`, `mail_prefs`, and all `budgets` owned by `actor`.
/// - Releases all active claims where `p.claimed_by == Some(actor)` (`claimed_by = None, purchased = false`).
/// - Deletes all personal `AccountUser(actor)` presents.
/// - For every group `g` containing `actor`:
///   - Removes `actor` from `g.members`, every subgroup's `account_members`, `g.admins`,
///     and `g.admin_reveal_own_claims`.
///   - If no members remain: deletes `g` and ALL its subgroups, managed persons, presents, and budgets.
///   - If members remain and `g.created_by == actor`: transfers `g.created_by` to a remaining admin
///     (or else a remaining member) and guarantees `g.admins.contains(new_creator)`.
///   - Scrubs `created_by` on all surviving managed persons and presents in the group (reassigning
///     to the group's surviving `created_by`) leaving ZERO dangling references to `actor`.
#[verifier::opaque]
pub open spec fn erase_user_account(s: SystemState, actor: UserId) -> SystemState {
    let surviving = surviving_groups_after_erasure(s, actor);
    SystemState {
        groups: Map::new(
            surviving,
            |g_id: GroupId| {
                let g = s.groups[g_id];
                if !g.members.contains(actor) {
                    g
                } else {
                    let new_creator = erased_group_new_creator(g, actor);
                    Group {
                        id: g.id,
                        created_by: new_creator,
                        members: g.members.remove(actor),
                        admins: g.admins.remove(actor).insert(new_creator),
                        admin_reveal_own_claims: g.admin_reveal_own_claims.remove(actor),
                    }
                }
            },
        ),
        managed_persons: Map::new(
            s.managed_persons.dom().filter(
                |mp_id: ManagedPersonId| surviving.contains(s.managed_persons[mp_id].group_id),
            ),
            |mp_id: ManagedPersonId| {
                let mp = s.managed_persons[mp_id];
                if mp.created_by == actor {
                    ManagedPerson {
                        created_by: erased_group_new_creator(s.groups[mp.group_id], actor),
                        ..mp
                    }
                } else {
                    mp
                }
            },
        ),
        subgroups: Map::new(
            s.subgroups.dom().filter(
                |sg_id: SubgroupId| surviving.contains(s.subgroups[sg_id].group_id),
            ),
            |sg_id: SubgroupId| {
                let sg = s.subgroups[sg_id];
                if sg.account_members.contains(actor) {
                    Subgroup {
                        account_members: sg.account_members.remove(actor),
                        ..sg
                    }
                } else {
                    sg
                }
            },
        ),
        presents: Map::new(
            s.presents.dom().filter(
                |p_id: PresentId|
                    surviving.contains(s.presents[p_id].group_id)
                        && s.presents[p_id].target != RecipientTarget::AccountUser(actor),
            ),
            |p_id: PresentId| {
                let p = s.presents[p_id];
                let new_created_by = if p.created_by == actor {
                    erased_group_new_creator(s.groups[p.group_id], actor)
                } else {
                    p.created_by
                };
                let new_claimed_by = if p.claimed_by == Some(actor) {
                    None
                } else {
                    p.claimed_by
                };
                let new_purchased = if p.claimed_by == Some(actor) {
                    false
                } else {
                    p.purchased
                };
                Present {
                    created_by: new_created_by,
                    claimed_by: new_claimed_by,
                    purchased: new_purchased,
                    ..p
                }
            },
        ),
        budgets: Map::new(
            s.budgets.dom().filter(
                |key: (GroupId, UserId)| surviving.contains(key.0) && key.1 != actor,
            ),
            |key: (GroupId, UserId)| s.budgets[key],
        ),
        mail_prefs: s.mail_prefs.remove(actor),
        consents: s.consents.remove(actor),
    }
}

pub open spec fn step(s: SystemState, action: Action) -> Result<SystemState, ProtocolError> {
    match action {
        Action::CreateGroup { group_id, creator } => create_group(s, group_id, creator),
        Action::JoinGroup { group_id, user } => join_group(s, group_id, user),
        Action::DeleteGroup { actor, group_id } => delete_group(s, actor, group_id),
        Action::CreateManagedPerson {
            actor,
            group_id,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        } => {
            create_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            )
        }
        Action::UpdateManagedPerson {
            actor,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        } => {
            update_managed_person(
                s,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            )
        }
        Action::CreateSubgroup { actor, group_id, sg_id } => {
            create_subgroup(s, actor, group_id, sg_id)
        }
        Action::AssignMemberToSubgroup { actor, group_id, sg_id, user } => {
            assign_member_to_subgroup(s, actor, group_id, sg_id, user)
        }
        Action::UnassignMemberFromSubgroup { actor, group_id, sg_id, user } => {
            unassign_member_from_subgroup(s, actor, group_id, sg_id, user)
        }
        Action::AssignManagedPersonToSubgroup { actor, group_id, sg_id, mp_id } => {
            assign_managed_person_to_subgroup(s, actor, group_id, sg_id, mp_id)
        }
        Action::UnassignManagedPersonFromSubgroup { actor, group_id, sg_id, mp_id } => {
            unassign_managed_person_from_subgroup(s, actor, group_id, sg_id, mp_id)
        }
        Action::AddPresent { actor, present_id, group_id, target, content_id, price_cents } => {
            add_present(s, actor, present_id, group_id, target, content_id, price_cents)
        }
        Action::EditPresent { actor, present_id, new_content_id, new_price_cents } => {
            edit_present(s, actor, present_id, new_content_id, new_price_cents)
        }
        Action::RemovePresent { actor, present_id } => remove_present(s, actor, present_id),
        Action::ClaimPresent { actor, present_id } => claim_present(s, actor, present_id),
        Action::UnclaimPresent { actor, present_id } => unclaim_present(s, actor, present_id),
        Action::MarkPurchased { actor, present_id, purchased } => {
            mark_purchased(s, actor, present_id, purchased)
        }
        Action::SetTotalBudget { actor, group_id, owner, total_budget } => {
            set_total_budget(s, actor, group_id, owner, total_budget)
        }
        Action::SetSubgroupBudget { actor, group_id, owner, sg_id, limit_cents } => {
            set_subgroup_budget(s, actor, group_id, owner, sg_id, limit_cents)
        }
        Action::SetMailPreferences { user, prefs } => set_mail_preferences(s, user, prefs),
        Action::SetMemberAdmin { actor, group_id, target_user, make_admin } => {
            set_member_admin(s, actor, group_id, target_user, make_admin)
        }
        Action::SetAdminRevealOwnClaims { actor, group_id, reveal } => {
            set_admin_reveal_own_claims(s, actor, group_id, reveal)
        }
        Action::AdminAddMember { actor, group_id, new_member } => {
            admin_add_member(s, actor, group_id, new_member)
        }
        Action::AdminAddPresentForMember {
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        } => {
            admin_add_present_for_member(
                s,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                price_cents,
            )
        }
        Action::RecordConsent {
            actor,
            req_preferences,
            req_external_media,
            gpc_signal,
            now,
        } => {
            record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now)
        }
        Action::EraseUserAccount { actor } => Ok(erase_user_account(s, actor)),
    }
}

/// Executes a finite sequence of actions, retaining the current state whenever
/// an action is rejected with an error.
pub open spec fn run_trace(s: SystemState, actions: Seq<Action>) -> SystemState
    decreases actions.len(),
{
    if actions.len() == 0 {
        s
    } else {
        let prev = run_trace(s, actions.drop_last());
        match step(prev, actions.last()) {
            Ok(next) => next,
            Err(_) => prev,
        }
    }
}

// ============================================================================
// 6. Formal Theorems & Proofs
// ============================================================================

/// Helper: any recipient of a present in a well-formed state is a member of `p.group_id`.
pub proof fn lemma_recipient_is_group_member(s: SystemState, p_id: PresentId, actor: UserId)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        is_recipient(s, s.presents[p_id], actor),
    ensures
        s.groups.contains_key(s.presents[p_id].group_id),
        s.groups[s.presents[p_id].group_id].members.contains(actor),
{
    let p = s.presents[p_id];
    match p.target {
        RecipientTarget::AccountUser(u) => {
            assert(actor == u);
            assert(s.groups[p.group_id].members.contains(u));
        }
        RecipientTarget::ManagedPerson(_) => {
            assert(false);
        }
        RecipientTarget::Subgroup(sg) => {
            assert(s.subgroups.contains_key(sg));
            assert(s.subgroups[sg].group_id == p.group_id);
            assert(s.subgroups[sg].account_members.contains(actor));
            assert(s.groups[p.group_id].members.contains(actor));
        }
    }
}

/// Theorem 0: Initial state is well-formed.
pub proof fn lemma_init_state_wf()
    ensures
        wf(init_state()),
{
    reveal(wf_consents_map);
}

/// Theorem 1a (Generalized Recipient Blindness — ALL 3 Target Kinds):
/// Whenever `is_recipient(s, p, viewer)` holds (whether `p` targets `AccountUser(viewer)`
/// OR `Subgroup(sg)` containing `viewer`), `project_present(s, p_id, viewer)` ALWAYS
/// returns `Some(view)` with `view.claimed_by.is_none()` and `!view.purchased`.
pub proof fn lemma_recipient_blindness_generalized(
    s: SystemState,
    p_id: PresentId,
    viewer: UserId,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        is_recipient(s, s.presents[p_id], viewer),
    ensures
        project_present(s, p_id, viewer).is_some(),
        project_present(s, p_id, viewer).unwrap().id == p_id,
        project_present(s, p_id, viewer).unwrap().target == s.presents[p_id].target,
        project_present(s, p_id, viewer).unwrap().claimed_by.is_none(),
        !project_present(s, p_id, viewer).unwrap().purchased,
{
    lemma_recipient_is_group_member(s, p_id, viewer);
}

/// Theorem 1b (AccountUser Recipient Blindness Corollary):
pub proof fn lemma_recipient_blindness(s: SystemState, p_id: PresentId, viewer: UserId)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.presents[p_id].target == RecipientTarget::AccountUser(viewer),
    ensures
        project_present(s, p_id, viewer).is_some(),
        project_present(s, p_id, viewer).unwrap().id == p_id,
        project_present(s, p_id, viewer).unwrap().target == RecipientTarget::AccountUser(viewer),
        project_present(s, p_id, viewer).unwrap().claimed_by.is_none(),
        !project_present(s, p_id, viewer).unwrap().purchased,
{
    lemma_recipient_blindness_generalized(s, p_id, viewer);
}

/// Theorem 2a (Generalized Recipient Observational & Oracle Non-Interference):
/// For ANY `actor` with `is_recipient(s1, p, actor)` (individual OR subgroup member),
/// two well-formed states differing only in `claimed_by`/`purchased` on `p_id` produce:
/// - Identical projected views for `actor` across the ENTIRE system.
/// - Identical `Err(SelfActionForbidden)` on `claim_present`, `unclaim_present`, and
///   `mark_purchased` (zero oracle leakage even for subgroup gifts!).
/// - Identical recipient views after valid `edit_present` and identical post-states
///   after `remove_present`.
pub proof fn lemma_recipient_non_interference_generalized(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    actor: UserId,
    purchased_arg: bool,
    new_content: ContentId,
    new_price: Option<nat>,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], actor),
    ensures
        is_recipient(s2, s2.presents[p_id], actor),
        // 1. Direct view of p_id is identical
        project_present(s1, p_id, actor) == project_present(s2, p_id, actor),
        // 2. Whole-system view for actor across ALL presents is identical
        forall|q_id: PresentId|
            project_present(s1, q_id, actor) == project_present(s2, q_id, actor),
        // 3. Zero error/oracle side channel on claim/unclaim/purchase
        claim_present(s1, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        claim_present(s2, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        unclaim_present(s1, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        unclaim_present(s2, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        mark_purchased(s1, actor, p_id, purchased_arg) == Err(ProtocolError::SelfActionForbidden),
        mark_purchased(s2, actor, p_id, purchased_arg) == Err(ProtocolError::SelfActionForbidden),
        // 4. Editing succeeds in both states (when price valid) and views remain identical
        valid_price(new_price) ==> (
            edit_present(s1, actor, p_id, new_content, new_price).is_ok()
                && edit_present(s2, actor, p_id, new_content, new_price).is_ok()
                && project_present(
                    edit_present(s1, actor, p_id, new_content, new_price).unwrap(),
                    p_id,
                    actor,
                ) == project_present(
                    edit_present(s2, actor, p_id, new_content, new_price).unwrap(),
                    p_id,
                    actor,
                )
        ),
        // 5. Removing succeeds in both states and collapses them to identical states
        remove_present(s1, actor, p_id).is_ok(),
        remove_present(s2, actor, p_id).is_ok(),
        remove_present(s1, actor, p_id).unwrap() == remove_present(s2, actor, p_id).unwrap(),
{
    lemma_recipient_is_group_member(s1, p_id, actor);
    assert(is_recipient(s2, s2.presents[p_id], actor));
    lemma_recipient_is_group_member(s2, p_id, actor);

    assert forall|q_id: PresentId|
        project_present(s1, q_id, actor) == project_present(s2, q_id, actor)
    by {
        if q_id != p_id && s1.presents.contains_key(q_id) {
            assert(s1.presents[q_id] == s2.presents[q_id]);
        }
    }

    assert(can_manage_present(s1, s1.presents[p_id], actor));
    assert(can_manage_present(s2, s2.presents[p_id], actor));

    let r1 = remove_present(s1, actor, p_id).unwrap();
    let r2 = remove_present(s2, actor, p_id).unwrap();
    assert(r1.presents =~= r2.presents);
    assert(r1 == r2);
}

/// Theorem 2b (AccountUser Non-Interference Corollary):
pub proof fn lemma_recipient_non_interference(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    recipient: UserId,
    purchased_arg: bool,
    new_content: ContentId,
    new_price: Option<nat>,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        s1.presents[p_id].target == RecipientTarget::AccountUser(recipient),
    ensures
        project_present(s1, p_id, recipient) == project_present(s2, p_id, recipient),
        forall|q_id: PresentId|
            project_present(s1, q_id, recipient) == project_present(s2, q_id, recipient),
        claim_present(s1, recipient, p_id) == Err(ProtocolError::SelfActionForbidden),
        claim_present(s2, recipient, p_id) == Err(ProtocolError::SelfActionForbidden),
        unclaim_present(s1, recipient, p_id) == Err(ProtocolError::SelfActionForbidden),
        unclaim_present(s2, recipient, p_id) == Err(ProtocolError::SelfActionForbidden),
        mark_purchased(s1, recipient, p_id, purchased_arg)
            == Err(ProtocolError::SelfActionForbidden),
        mark_purchased(s2, recipient, p_id, purchased_arg)
            == Err(ProtocolError::SelfActionForbidden),
        remove_present(s1, recipient, p_id).unwrap()
            == remove_present(s2, recipient, p_id).unwrap(),
{
    lemma_recipient_non_interference_generalized(
        s1,
        s2,
        p_id,
        recipient,
        purchased_arg,
        new_content,
        new_price,
    );
}

/// Theorem 3a (Group Visibility Prevents Duplicate Purchases — General):
/// For any well-formed state `s`, any present `p_id`, and any group member `v`
/// who is NOT a recipient (`!is_recipient(s, p, v)`), `project_present(s, p_id, v)`
/// exposes the exact `p.claimed_by` and `p.purchased` values.
pub proof fn lemma_group_visibility_prevents_duplicates(
    s: SystemState,
    p_id: PresentId,
    v: UserId,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.groups[s.presents[p_id].group_id].members.contains(v),
        !is_recipient(s, s.presents[p_id], v),
    ensures
        project_present(s, p_id, v) == Some(PresentView {
            id: s.presents[p_id].id,
            target: s.presents[p_id].target,
            created_by: s.presents[p_id].created_by,
            content_id: s.presents[p_id].content_id,
            price_cents: s.presents[p_id].price_cents,
            claimed_by: s.presents[p_id].claimed_by,
            purchased: s.presents[p_id].purchased,
        }),
{
    let p = s.presents[p_id];
    assert(s.groups.contains_key(p.group_id));
}

/// Theorem 3b (Managed Person Full Group Visibility):
/// For any present targeting `ManagedPerson(mp_id)`, EVERY signed-in member `v`
/// of the group — INCLUDING the parent `p.created_by` who added the child's gift —
/// sees the exact `claimed_by` and `purchased` status, preventing duplicate gifts
/// for children!
pub proof fn lemma_managed_person_full_group_visibility(
    s: SystemState,
    p_id: PresentId,
    mp_id: ManagedPersonId,
    v: UserId,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.presents[p_id].target == RecipientTarget::ManagedPerson(mp_id),
        s.groups[s.presents[p_id].group_id].members.contains(v),
    ensures
        !is_recipient(s, s.presents[p_id], v),
        project_present(s, p_id, v) == Some(PresentView {
            id: s.presents[p_id].id,
            target: RecipientTarget::ManagedPerson(mp_id),
            created_by: s.presents[p_id].created_by,
            content_id: s.presents[p_id].content_id,
            price_cents: s.presents[p_id].price_cents,
            claimed_by: s.presents[p_id].claimed_by,
            purchased: s.presents[p_id].purchased,
        }),
        // Explicitly holds for the parent/creator who added the child's gift as well:
        project_present(s, p_id, s.presents[p_id].created_by) == Some(PresentView {
            id: s.presents[p_id].id,
            target: RecipientTarget::ManagedPerson(mp_id),
            created_by: s.presents[p_id].created_by,
            content_id: s.presents[p_id].content_id,
            price_cents: s.presents[p_id].price_cents,
            claimed_by: s.presents[p_id].claimed_by,
            purchased: s.presents[p_id].purchased,
        }),
{
    let p = s.presents[p_id];
    assert(s.groups.contains_key(p.group_id));
    assert(s.groups[p.group_id].members.contains(p.created_by));
    assert(!is_recipient(s, p, v));
    assert(!is_recipient(s, p, p.created_by));
}

/// Theorem 3c (Subgroup Non-Member Visibility):
/// For any present targeting `Subgroup(sg_id)` and any group member `v` NOT in
/// `sg.account_members`, `v` sees the exact `claimed_by` and `purchased` status.
pub proof fn lemma_subgroup_non_member_visibility(
    s: SystemState,
    p_id: PresentId,
    sg_id: SubgroupId,
    v: UserId,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.presents[p_id].target == RecipientTarget::Subgroup(sg_id),
        s.groups[s.presents[p_id].group_id].members.contains(v),
        !s.subgroups[sg_id].account_members.contains(v),
    ensures
        !is_recipient(s, s.presents[p_id], v),
        project_present(s, p_id, v) == Some(PresentView {
            id: s.presents[p_id].id,
            target: RecipientTarget::Subgroup(sg_id),
            created_by: s.presents[p_id].created_by,
            content_id: s.presents[p_id].content_id,
            price_cents: s.presents[p_id].price_cents,
            claimed_by: s.presents[p_id].claimed_by,
            purchased: s.presents[p_id].purchased,
        }),
{
    let p = s.presents[p_id];
    assert(s.groups.contains_key(p.group_id));
    assert(s.subgroups.contains_key(sg_id));
    assert(!is_recipient(s, p, v));
}

/// Theorem 4 (Non-Member Isolation):
/// A user who is not a member of a present's group cannot view, claim, unclaim,
/// mark purchased, edit, or remove that present.
pub proof fn lemma_non_member_no_access(
    s: SystemState,
    p_id: PresentId,
    actor: UserId,
    purchased: bool,
    new_content: ContentId,
    new_price: Option<nat>,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        !s.groups[s.presents[p_id].group_id].members.contains(actor),
    ensures
        project_present(s, p_id, actor).is_none(),
        claim_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
        unclaim_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
        mark_purchased(s, actor, p_id, purchased) == Err(ProtocolError::NotGroupMember),
        edit_present(s, actor, p_id, new_content, new_price) == Err(ProtocolError::NotGroupMember),
        remove_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
{
}

/// Theorem 5 (Generalized No Self-Claiming):
/// Whenever `is_recipient(s, p, actor)` (individual OR subgroup member),
/// `claim_present(s, actor, p_id)` ALWAYS fails with `Err(SelfActionForbidden)`,
/// and `p.claimed_by != Some(actor)` holds in every well-formed state.
pub proof fn lemma_no_self_claim(s: SystemState, actor: UserId, p_id: PresentId)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        is_recipient(s, s.presents[p_id], actor),
    ensures
        claim_present(s, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        s.presents[p_id].claimed_by != Some(actor),
{
    lemma_recipient_is_group_member(s, p_id, actor);
}

/// Theorem 6 (Exclusivity / No Double-Buying):
/// If `p.claimed_by == Some(b1)`, then for ANY non-recipient group member `actor`,
/// `claim_present(s, actor, p_id)` fails with `Err(AlreadyClaimed)`, and for ANY
/// actor whatsoever, `claim_present` fails, leaving `p.claimed_by == Some(b1)`.
pub proof fn lemma_exclusivity_no_double_buy(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    b1: UserId,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.presents[p_id].claimed_by == Some(b1),
    ensures
        claim_present(s, actor, p_id).is_err(),
        (s.groups[s.presents[p_id].group_id].members.contains(actor)
            && !is_recipient(s, s.presents[p_id], actor))
            ==> claim_present(s, actor, p_id) == Err(ProtocolError::AlreadyClaimed),
        s.presents[p_id].claimed_by == Some(b1),
{
}

/// Theorem 7 (Claim Preconditions & Postconditions):
/// `claim_present` succeeds ONLY when the present exists, is unclaimed, `actor` is
/// a group member, and `!is_recipient(s, p, actor)`. Afterward `claimed_by == Some(actor)`,
/// `purchased == false`, and `wf(s_next)` holds.
pub proof fn lemma_claim_succeeds_only_when_unclaimed(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
)
    requires
        wf(s),
        claim_present(s, actor, p_id).is_ok(),
    ensures
        ({
            let s_next = claim_present(s, actor, p_id).unwrap();
            &&& s.presents.contains_key(p_id)
            &&& s.presents[p_id].claimed_by.is_none()
            &&& !is_recipient(s, s.presents[p_id], actor)
            &&& s.groups[s.presents[p_id].group_id].members.contains(actor)
            &&& s_next.presents.dom() == s.presents.dom()
            &&& s_next.presents[p_id].claimed_by == Some(actor)
            &&& !s_next.presents[p_id].purchased
            &&& s_next.presents[p_id].target == s.presents[p_id].target
            &&& s_next.presents[p_id].group_id == s.presents[p_id].group_id
            &&& wf(s_next)
        }),
{
    let s_next = claim_present(s, actor, p_id).unwrap();
    assert(wf_presents(s_next)) by {
        assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.contains_key(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == q.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == q.group_id
                }
            }
            &&& match q.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, q, buyer)
                        && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != p_id {
                assert(s.presents.contains_key(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
            }
        }
    }
}

/// Theorem 8 (Unclaim Authorization):
/// Only `p.claimed_by == Some(actor)` can unclaim; afterward `claimed_by == None`,
/// `purchased == false`, and `wf(s_next)` holds. Any other actor is rejected.
pub proof fn lemma_unclaim_authorization(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
)
    requires
        wf(s),
    ensures
        unclaim_present(s, actor, p_id).is_ok() ==> ({
            let s_next = unclaim_present(s, actor, p_id).unwrap();
            &&& s.presents.contains_key(p_id)
            &&& s.presents[p_id].claimed_by == Some(actor)
            &&& !is_recipient(s, s.presents[p_id], actor)
            &&& s_next.presents[p_id].claimed_by.is_none()
            &&& !s_next.presents[p_id].purchased
            &&& wf(s_next)
        }),
        (s.presents.contains_key(p_id) && s.presents[p_id].claimed_by != Some(actor))
            ==> unclaim_present(s, actor, p_id).is_err(),
{
    if unclaim_present(s, actor, p_id).is_ok() {
        let s_next = unclaim_present(s, actor, p_id).unwrap();
        assert(wf_presents(s_next)) by {
            assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
                let q = s_next.presents[q_id];
                &&& q.id == q_id
                &&& s_next.groups.contains_key(q.group_id)
                &&& s_next.groups[q.group_id].members.contains(q.created_by)
                &&& valid_price(q.price_cents)
                &&& match q.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[q.group_id].members.contains(u)
                    }
                    RecipientTarget::ManagedPerson(mp_id) => {
                        s_next.managed_persons.contains_key(mp_id)
                            && s_next.managed_persons[mp_id].group_id == q.group_id
                    }
                    RecipientTarget::Subgroup(sg_id) => {
                        s_next.subgroups.contains_key(sg_id)
                            && s_next.subgroups[sg_id].group_id == q.group_id
                    }
                }
                &&& match q.claimed_by {
                    Some(buyer) => {
                        !is_recipient(s_next, q, buyer)
                            && s_next.groups[q.group_id].members.contains(buyer)
                    }
                    None => true,
                }
                &&& (q.purchased ==> q.claimed_by.is_some())
            } by {
                if q_id != p_id {
                    assert(s.presents.contains_key(q_id));
                    assert(s_next.presents[q_id] == s.presents[q_id]);
                }
            }
        }
    }
}

/// Theorem 9 (Purchase Authorization):
/// Only `p.claimed_by == Some(actor)` can toggle `purchased`; preserves `wf(s_next)`
/// (including `purchased ==> claimed_by.is_some()`). Any other actor is rejected.
pub proof fn lemma_purchase_authorization(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    purchased: bool,
)
    requires
        wf(s),
    ensures
        mark_purchased(s, actor, p_id, purchased).is_ok() ==> ({
            let s_next = mark_purchased(s, actor, p_id, purchased).unwrap();
            &&& s.presents.contains_key(p_id)
            &&& s.presents[p_id].claimed_by == Some(actor)
            &&& !is_recipient(s, s.presents[p_id], actor)
            &&& s_next.presents[p_id].claimed_by == Some(actor)
            &&& s_next.presents[p_id].purchased == purchased
            &&& wf(s_next)
        }),
        (s.presents.contains_key(p_id) && s.presents[p_id].claimed_by != Some(actor))
            ==> mark_purchased(s, actor, p_id, purchased).is_err(),
{
    if mark_purchased(s, actor, p_id, purchased).is_ok() {
        let s_next = mark_purchased(s, actor, p_id, purchased).unwrap();
        assert(wf_presents(s_next)) by {
            assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
                let q = s_next.presents[q_id];
                &&& q.id == q_id
                &&& s_next.groups.contains_key(q.group_id)
                &&& s_next.groups[q.group_id].members.contains(q.created_by)
                &&& valid_price(q.price_cents)
                &&& match q.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[q.group_id].members.contains(u)
                    }
                    RecipientTarget::ManagedPerson(mp_id) => {
                        s_next.managed_persons.contains_key(mp_id)
                            && s_next.managed_persons[mp_id].group_id == q.group_id
                    }
                    RecipientTarget::Subgroup(sg_id) => {
                        s_next.subgroups.contains_key(sg_id)
                            && s_next.subgroups[sg_id].group_id == q.group_id
                    }
                }
                &&& match q.claimed_by {
                    Some(buyer) => {
                        !is_recipient(s_next, q, buyer)
                            && s_next.groups[q.group_id].members.contains(buyer)
                    }
                    None => true,
                }
                &&& (q.purchased ==> q.claimed_by.is_some())
            } by {
                if q_id != p_id {
                    assert(s.presents.contains_key(q_id));
                    assert(s_next.presents[q_id] == s.presents[q_id]);
                }
            }
        }
    }
}

/// Theorem 10 (Recipient Owns Individual Wishlist):
/// For `AccountUser` presents:
/// - `add_present` only succeeds when `actor == target_user` (admin-on-behalf creation
///   uses `admin_add_present_for_member`).
/// - Non-admin non-recipients (including non-members) can NEVER edit or remove another
///   member's `AccountUser` wishlist item (only the recipient or an active group admin
///   satisfies `can_manage_present`).
/// - `edit_present` preserves `claimed_by`/`purchased`, and all three preserve `wf`.
pub proof fn lemma_recipient_owns_wishlist(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    g_id: GroupId,
    target_user: UserId,
    content_id: ContentId,
    price_cents: Option<nat>,
)
    requires
        wf(s),
    ensures
        add_present(
            s,
            actor,
            p_id,
            g_id,
            RecipientTarget::AccountUser(target_user),
            content_id,
            price_cents,
        ).is_ok() ==> ({
            let s_next = add_present(
                s,
                actor,
                p_id,
                g_id,
                RecipientTarget::AccountUser(target_user),
                content_id,
                price_cents,
            ).unwrap();
            &&& actor == target_user
            &&& s.groups.contains_key(g_id)
            &&& s.groups[g_id].members.contains(actor)
            &&& !s.presents.contains_key(p_id)
            &&& s_next.presents[p_id].target == RecipientTarget::AccountUser(actor)
            &&& s_next.presents[p_id].claimed_by.is_none()
            &&& !s_next.presents[p_id].purchased
            &&& wf(s_next)
        }),
        (s.presents.contains_key(p_id)
            && s.presents[p_id].target == RecipientTarget::AccountUser(target_user)
            && actor != target_user
            && !is_group_admin(s.groups[s.presents[p_id].group_id], actor))
            ==> edit_present(s, actor, p_id, content_id, price_cents).is_err(),
        (s.presents.contains_key(p_id)
            && s.presents[p_id].target == RecipientTarget::AccountUser(target_user)
            && actor != target_user
            && !is_group_admin(s.groups[s.presents[p_id].group_id], actor))
            ==> remove_present(s, actor, p_id).is_err(),
        edit_present(s, actor, p_id, content_id, price_cents).is_ok() ==> ({
            let s_next = edit_present(s, actor, p_id, content_id, price_cents).unwrap();
            &&& s.presents.contains_key(p_id)
            &&& can_manage_present(s, s.presents[p_id], actor)
            &&& s_next.presents[p_id].content_id == content_id
            &&& s_next.presents[p_id].price_cents == price_cents
            &&& s_next.presents[p_id].claimed_by == s.presents[p_id].claimed_by
            &&& s_next.presents[p_id].purchased == s.presents[p_id].purchased
            &&& wf(s_next)
        }),
        remove_present(s, actor, p_id).is_ok() ==> ({
            let s_next = remove_present(s, actor, p_id).unwrap();
            &&& s.presents.contains_key(p_id)
            &&& can_manage_present(s, s.presents[p_id], actor)
            &&& !s_next.presents.contains_key(p_id)
            &&& wf(s_next)
        }),
{
    if add_present(
        s,
        actor,
        p_id,
        g_id,
        RecipientTarget::AccountUser(target_user),
        content_id,
        price_cents,
    ).is_ok() {
        lemma_add_present_preserves_wf(
            s,
            actor,
            p_id,
            g_id,
            RecipientTarget::AccountUser(target_user),
            content_id,
            price_cents,
        );
    }
    if edit_present(s, actor, p_id, content_id, price_cents).is_ok() {
        lemma_edit_present_preserves_wf(s, actor, p_id, content_id, price_cents);
    }
    if remove_present(s, actor, p_id).is_ok() {
        lemma_remove_present_preserves_wf(s, actor, p_id);
    }
}

/// Theorem 11 (Exclusive Subgroup Partition):
/// In every well-formed state `s`:
/// - Every account member belongs to at most ONE subgroup within any group `g_id`,
///   and `user_subgroup_in_group(s, g_id, u)` uniquely identifies it.
/// - Every managed person belongs to at most ONE subgroup across the entire system,
///   and `managed_person_subgroup(s, mp_id)` uniquely identifies it.
pub proof fn lemma_exclusive_subgroup_partition(
    s: SystemState,
    sg1: SubgroupId,
    sg2: SubgroupId,
    u: UserId,
    mp_id: ManagedPersonId,
)
    requires
        wf(s),
    ensures
        // Account user uniqueness within a group
        (s.subgroups.contains_key(sg1)
            && s.subgroups.contains_key(sg2)
            && s.subgroups[sg1].group_id == s.subgroups[sg2].group_id
            && s.subgroups[sg1].account_members.contains(u)
            && s.subgroups[sg2].account_members.contains(u))
            ==> sg1 == sg2,
        // Unique bucket lookup for assigned account user
        (s.subgroups.contains_key(sg1) && s.subgroups[sg1].account_members.contains(u))
            ==> user_subgroup_in_group(s, s.subgroups[sg1].group_id, u) == Some(sg1),
        // Managed person global uniqueness
        (s.subgroups.contains_key(sg1)
            && s.subgroups.contains_key(sg2)
            && s.subgroups[sg1].managed_members.contains(mp_id)
            && s.subgroups[sg2].managed_members.contains(mp_id))
            ==> sg1 == sg2,
        // Unique bucket lookup for assigned managed person
        (s.subgroups.contains_key(sg1) && s.subgroups[sg1].managed_members.contains(mp_id))
            ==> managed_person_subgroup(s, mp_id) == Some(sg1),
{
    if s.subgroups.contains_key(sg1) && s.subgroups[sg1].account_members.contains(u) {
        let g_id = s.subgroups[sg1].group_id;
        assert(exists|sg: SubgroupId|
            #[trigger] s.subgroups.contains_key(sg)
                && s.subgroups[sg].group_id == g_id
                && s.subgroups[sg].account_members.contains(u));
        let chosen = choose|sg: SubgroupId|
            s.subgroups.contains_key(sg)
                && s.subgroups[sg].group_id == g_id
                && s.subgroups[sg].account_members.contains(u);
        assert(chosen == sg1);
    }
    if s.subgroups.contains_key(sg1) && s.subgroups[sg1].managed_members.contains(mp_id) {
        assert(exists|sg: SubgroupId|
            #[trigger] s.subgroups.contains_key(sg)
                && s.subgroups[sg].managed_members.contains(mp_id));
        let chosen = choose|sg: SubgroupId|
            s.subgroups.contains_key(sg)
                && s.subgroups[sg].managed_members.contains(mp_id);
        assert(chosen == sg1);
    }
}

/// Theorem 12 (Subgroup Assignment Active-Claim Safety & `wf` Preservation):
/// Assigning an `AccountUser` `user` to `Subgroup(sg_id)`:
/// 1. MUST reject whenever `user` currently has an active claim (`claimed_by == Some(user)`)
///    on ANY present targeting `Subgroup(sg_id)` (returning `Err(ActiveClaimConflict)` when
///    all prior membership/partition checks pass).
/// 2. Whenever `assign_member_to_subgroup` succeeds, `wf(s_next)` holds — guaranteeing
///    no active claimer is EVER a recipient of their own claimed gift and preserving
///    the exclusive subgroup partition.
pub proof fn lemma_subgroup_assignment_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    user: UserId,
)
    requires
        wf(s),
    ensures
        // 1. Active claim on target subgroup MUST cause rejection
        has_active_claim_on_subgroup(s, user, sg_id)
            ==> assign_member_to_subgroup(s, actor, group_id, sg_id, user).is_err(),
        // Specifically returns ActiveClaimConflict when structural, oracle, & partition checks pass
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && s.subgroups.contains_key(sg_id)
            && s.subgroups[sg_id].group_id == group_id
            && s.groups[group_id].members.contains(user)
            && !(actor != user && s.subgroups[sg_id].account_members.contains(actor))
            && !(exists|other_sg: SubgroupId|
                #[trigger] s.subgroups.contains_key(other_sg)
                    && other_sg != sg_id
                    && s.subgroups[other_sg].group_id == group_id
                    && s.subgroups[other_sg].account_members.contains(user))
            && has_active_claim_on_subgroup(s, user, sg_id))
            ==> assign_member_to_subgroup(s, actor, group_id, sg_id, user)
                == Err(ProtocolError::ActiveClaimConflict),
        // 2. Successful assignment preserves wf(s_next) (including anti-self-claim & partition)
        assign_member_to_subgroup(s, actor, group_id, sg_id, user).is_ok()
            ==> wf(assign_member_to_subgroup(s, actor, group_id, sg_id, user).unwrap()),
{
    if assign_member_to_subgroup(s, actor, group_id, sg_id, user).is_ok() {
        let s_next = assign_member_to_subgroup(s, actor, group_id, sg_id, user).unwrap();
        assert(wf_groups(s_next));
        assert(wf_managed_persons(s_next));
        assert(wf_subgroups(s_next)) by {
            assert forall|k: SubgroupId| #[trigger] s_next.subgroups.contains_key(k) implies {
                let sg = s_next.subgroups[k];
                &&& sg.id == k
                &&& s_next.groups.contains_key(sg.group_id)
                &&& (forall|u: UserId|
                    #[trigger] sg.account_members.contains(u)
                        ==> s_next.groups[sg.group_id].members.contains(u))
                &&& (forall|mp_id: ManagedPersonId|
                    #[trigger] sg.managed_members.contains(mp_id)
                        ==> s_next.managed_persons.contains_key(mp_id)
                            && s_next.managed_persons[mp_id].group_id == sg.group_id)
            } by {
                assert(s.subgroups.contains_key(k));
                if k == sg_id {
                    let sg = s_next.subgroups[sg_id];
                    assert forall|u: UserId| #[trigger] sg.account_members.contains(u) implies
                        s_next.groups[sg.group_id].members.contains(u)
                    by {
                        if u != user {
                            assert(s.subgroups[sg_id].account_members.contains(u));
                        }
                    }
                } else {
                    assert(s_next.subgroups[k] == s.subgroups[k]);
                }
            }
        }
        assert(wf_subgroup_partition(s_next)) by {
            assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
                s_next.subgroups.contains_key(sg1)
                    && s_next.subgroups.contains_key(sg2)
                    && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                    && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                    && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
                implies sg1 == sg2
            by {
                assert(s.subgroups.contains_key(sg1));
                assert(s.subgroups.contains_key(sg2));
                if sg1 != sg2 {
                    if sg1 == sg_id {
                        assert(s_next.subgroups[sg2] == s.subgroups[sg2]);
                        assert(s.subgroups[sg2].account_members.contains(u));
                        if u == user {
                            assert(s.subgroups[sg2].group_id == group_id);
                            assert(exists|other_sg: SubgroupId|
                                #[trigger] s.subgroups.contains_key(other_sg)
                                    && other_sg != sg_id
                                    && s.subgroups[other_sg].group_id == group_id
                                    && s.subgroups[other_sg].account_members.contains(user));
                        } else {
                            assert(s.subgroups[sg1].account_members.contains(u));
                        }
                    } else if sg2 == sg_id {
                        assert(s_next.subgroups[sg1] == s.subgroups[sg1]);
                        assert(s.subgroups[sg1].account_members.contains(u));
                        if u == user {
                            assert(s.subgroups[sg1].group_id == group_id);
                            assert(exists|other_sg: SubgroupId|
                                #[trigger] s.subgroups.contains_key(other_sg)
                                    && other_sg != sg_id
                                    && s.subgroups[other_sg].group_id == group_id
                                    && s.subgroups[other_sg].account_members.contains(user));
                        } else {
                            assert(s.subgroups[sg2].account_members.contains(u));
                        }
                    } else {
                        assert(s.subgroups[sg1].account_members.contains(u));
                        assert(s.subgroups[sg2].account_members.contains(u));
                    }
                }
            }
            assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
                s_next.subgroups.contains_key(sg1)
                    && s_next.subgroups.contains_key(sg2)
                    && #[trigger] s_next.subgroups[sg1].managed_members.contains(mp_id)
                    && #[trigger] s_next.subgroups[sg2].managed_members.contains(mp_id)
                implies sg1 == sg2
            by {
                assert(s.subgroups[sg1].managed_members.contains(mp_id));
                assert(s.subgroups[sg2].managed_members.contains(mp_id));
            }
        }
        assert(wf_presents(s_next)) by {
            assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
                let p = s_next.presents[p_id];
                &&& p.id == p_id
                &&& s_next.groups.contains_key(p.group_id)
                &&& s_next.groups[p.group_id].members.contains(p.created_by)
                &&& valid_price(p.price_cents)
                &&& match p.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[p.group_id].members.contains(u)
                    }
                    RecipientTarget::ManagedPerson(mp_id) => {
                        s_next.managed_persons.contains_key(mp_id)
                            && s_next.managed_persons[mp_id].group_id == p.group_id
                    }
                    RecipientTarget::Subgroup(tsg) => {
                        s_next.subgroups.contains_key(tsg)
                            && s_next.subgroups[tsg].group_id == p.group_id
                    }
                }
                &&& match p.claimed_by {
                    Some(buyer) => {
                        !is_recipient(s_next, p, buyer)
                            && s_next.groups[p.group_id].members.contains(buyer)
                    }
                    None => true,
                }
                &&& (p.purchased ==> p.claimed_by.is_some())
            } by {
                assert(s.presents.contains_key(p_id));
                let p = s.presents[p_id];
                match p.claimed_by {
                    Some(buyer) => {
                        match p.target {
                            RecipientTarget::AccountUser(_) => {}
                            RecipientTarget::ManagedPerson(_) => {}
                            RecipientTarget::Subgroup(tsg) => {
                                if tsg == sg_id {
                                    if buyer == user {
                                        assert(s.presents.contains_key(p_id)
                                            && s.presents[p_id].target
                                                == RecipientTarget::Subgroup(sg_id)
                                            && s.presents[p_id].claimed_by == Some(user));
                                        assert(has_active_claim_on_subgroup(s, user, sg_id));
                                    } else {
                                        assert(!s.subgroups[sg_id].account_members.contains(buyer));
                                        assert(!s_next.subgroups[sg_id].account_members.contains(buyer));
                                    }
                                } else {
                                    assert(s_next.subgroups[tsg] == s.subgroups[tsg]);
                                }
                            }
                        }
                    }
                    None => {}
                }
            }
        }
        assert(wf_budgets(s_next)) by {
            assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
                let b = s_next.budgets[key];
                &&& b.owner == key.1
                &&& s_next.groups.contains_key(key.0)
                &&& s_next.groups[key.0].members.contains(key.1)
                &&& (forall|k_sg: SubgroupId|
                    #[trigger] b.subgroup_budgets.contains_key(k_sg)
                        ==> s_next.subgroups.contains_key(k_sg)
                            && s_next.subgroups[k_sg].group_id == key.0)
            } by {
                assert(s.budgets.contains_key(key));
                let b = s.budgets[key];
                assert forall|k_sg: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(k_sg) implies
                    s_next.subgroups.contains_key(k_sg) && s_next.subgroups[k_sg].group_id == key.0
                by {
                    assert(s.subgroups.contains_key(k_sg));
                    assert(s.subgroups[k_sg].group_id == key.0);
                }
            }
        }
    }
}

/// Theorem 12b (Oracle-Resistant Subgroup Assignment — Zero Buyer-Discovery Oracle):
/// If `actor != target_user` and `actor` is already a member of `sg_id`, then
/// `assign_member_to_subgroup` ALWAYS returns `Err(SelfActionForbidden)` BEFORE
/// checking `has_active_claim_on_subgroup` (or any other user's subgroup membership).
/// Consequently, across ANY two well-formed states `s1` and `s2` differing only in
/// claim/purchase state on a present `p_id`, `assign_member_to_subgroup` produces the
/// exact same `Err(SelfActionForbidden)` result — proving zero buyer-discovery oracle!
pub proof fn lemma_subgroup_assignment_oracle_resistance(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    target_user: UserId,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        s1.groups.contains_key(group_id),
        s1.subgroups.contains_key(sg_id),
        s1.subgroups[sg_id].group_id == group_id,
        s1.groups[group_id].members.contains(target_user),
        s1.subgroups[sg_id].account_members.contains(actor),
        actor != target_user,
    ensures
        // Rejected with SelfActionForbidden in BOTH states regardless of active claims
        assign_member_to_subgroup(s1, actor, group_id, sg_id, target_user)
            == Err(ProtocolError::SelfActionForbidden),
        assign_member_to_subgroup(s2, actor, group_id, sg_id, target_user)
            == Err(ProtocolError::SelfActionForbidden),
        // Exact observational equivalence (zero buyer-discovery oracle)
        assign_member_to_subgroup(s1, actor, group_id, sg_id, target_user)
            == assign_member_to_subgroup(s2, actor, group_id, sg_id, target_user),
{
    assert(s1.groups[group_id].members.contains(actor));
    assert(s2.groups[group_id].members.contains(actor));
    assert(s2.subgroups[sg_id].account_members.contains(actor));
}

/// Theorem 12c (Managed Person Group-Wide Management Alignment):
/// Matches production `src/domain/rules.rs::can_manage_present`: for any present
/// targeting `ManagedPerson(mp_id)`, ANY signed-in member of `p.group_id` (not only
/// `p.created_by`, so both parents/relatives can manage a child's wishlist) can edit
/// (with a valid price) or remove the present, preserving `wf`, while non-members
/// are rejected with `Err(NotGroupMember)`.
pub proof fn lemma_managed_person_group_management(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    mp_id: ManagedPersonId,
    new_content_id: ContentId,
    new_price_cents: Option<nat>,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        s.presents[p_id].target == RecipientTarget::ManagedPerson(mp_id),
    ensures
        s.groups[s.presents[p_id].group_id].members.contains(actor) ==> (
            can_manage_present(s, s.presents[p_id], actor)
                && (valid_price(new_price_cents) ==> (
                    edit_present(s, actor, p_id, new_content_id, new_price_cents).is_ok()
                        && wf(edit_present(s, actor, p_id, new_content_id, new_price_cents).unwrap())
                ))
                && remove_present(s, actor, p_id).is_ok()
                && wf(remove_present(s, actor, p_id).unwrap())
        ),
        !s.groups[s.presents[p_id].group_id].members.contains(actor) ==> (
            !can_manage_present(s, s.presents[p_id], actor)
                && edit_present(s, actor, p_id, new_content_id, new_price_cents)
                    == Err(ProtocolError::NotGroupMember)
                && remove_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember)
        ),
{
    let p = s.presents[p_id];
    assert(s.groups.contains_key(p.group_id));
    if s.groups[p.group_id].members.contains(actor) {
        if valid_price(new_price_cents) {
            lemma_edit_present_preserves_wf(s, actor, p_id, new_content_id, new_price_cents);
        }
        lemma_remove_present_preserves_wf(s, actor, p_id);
    }
}

/// Theorem 17 (Delete Group Preview Surprise-Shield Non-Interference):
/// For any two well-formed states `s1` and `s2` differing ONLY in `claimed_by`/`purchased`
/// on ANY present `p_id` where `is_recipient(s1, s1.presents[p_id], actor)` (covering both
/// `AccountUser(actor)` personal wishes AND `Subgroup(sg)` shared wishes where `actor` is
/// a subgroup member), `preview_delete_group(s1, actor, group_id)` and
/// `preview_delete_group(s2, actor, group_id)` return the EXACT SAME result.
/// Proves ZERO Surprise Shield leakage in the delete impact preview.
pub proof fn lemma_delete_group_preview_non_interference(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    actor: UserId,
    group_id: GroupId,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], actor),
    ensures
        is_recipient(s2, s2.presents[p_id], actor),
        preview_delete_group(s1, actor, group_id) == preview_delete_group(s2, actor, group_id),
{
    assert(is_recipient(s2, s2.presents[p_id], actor));
    if s1.groups.contains_key(group_id)
        && s1.groups[group_id].members.contains(actor)
        && s1.groups[group_id].created_by == actor
    {
        assert(group_managed_persons_dom(s1, group_id)
            =~= group_managed_persons_dom(s2, group_id));
        assert(group_subgroups_dom(s1, group_id) =~= group_subgroups_dom(s2, group_id));
        assert(group_presents_dom(s1, group_id) =~= group_presents_dom(s2, group_id)) by {
            assert forall|q_id: PresentId|
                group_presents_dom(s1, group_id).contains(q_id)
                    == group_presents_dom(s2, group_id).contains(q_id)
            by {
                if s1.presents.contains_key(q_id) {
                    if q_id != p_id {
                        assert(s1.presents[q_id] == s2.presents[q_id]);
                    } else {
                        assert(s1.presents[p_id].group_id == s2.presents[p_id].group_id);
                    }
                }
            }
        }
        assert(group_actor_claimed_presents_dom(s1, group_id, actor)
            =~= group_actor_claimed_presents_dom(s2, group_id, actor)) by {
            assert forall|q_id: PresentId|
                group_actor_claimed_presents_dom(s1, group_id, actor).contains(q_id)
                    == group_actor_claimed_presents_dom(s2, group_id, actor).contains(q_id)
            by {
                if s1.presents.contains_key(q_id) {
                    if q_id != p_id {
                        assert(s1.presents[q_id] == s2.presents[q_id]);
                    } else {
                        // By wf(s1) and wf(s2), a recipient can never be the claimant of p_id.
                        assert(s1.presents[p_id].claimed_by != Some(actor));
                        assert(s2.presents[p_id].claimed_by != Some(actor));
                    }
                }
            }
        }
        assert(group_visible_other_claimed_presents_dom(s1, group_id, actor)
            =~= group_visible_other_claimed_presents_dom(s2, group_id, actor)) by {
            assert forall|q_id: PresentId|
                group_visible_other_claimed_presents_dom(s1, group_id, actor).contains(q_id)
                    == group_visible_other_claimed_presents_dom(s2, group_id, actor).contains(q_id)
            by {
                if s1.presents.contains_key(q_id) {
                    if q_id != p_id {
                        assert(s1.presents[q_id] == s2.presents[q_id]);
                        assert(is_recipient(s1, s1.presents[q_id], actor)
                            == is_recipient(s2, s2.presents[q_id], actor));
                    } else {
                        // Since actor is a recipient of p_id in both states, !is_recipient is false.
                        assert(is_recipient(s1, s1.presents[p_id], actor));
                        assert(is_recipient(s2, s2.presents[p_id], actor));
                    }
                }
            }
        }
    }
}

/// Theorem 18 (Safe Group Deletion Authorization):
/// - Non-existent groups fail with `GroupNotFound`.
/// - Non-members fail with `NotGroupMember`.
/// - Non-creator members fail with `Forbidden`.
/// - Any non-creator attempt fails on `delete_group` and leaves the state unchanged in `run_trace`.
/// - The creator of an existing group is always a member (by `wf`) and authorized for both
///   `preview_delete_group` and `delete_group`.
pub proof fn lemma_delete_group_authorization(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
)
    requires
        wf(s),
    ensures
        !s.groups.contains_key(group_id) ==> (
            preview_delete_group(s, actor, group_id) == Err(ProtocolError::GroupNotFound)
                && delete_group(s, actor, group_id) == Err(ProtocolError::GroupNotFound)
                && run_trace(s, seq![Action::DeleteGroup { actor, group_id }]) == s
        ),
        (s.groups.contains_key(group_id) && !s.groups[group_id].members.contains(actor)) ==> (
            preview_delete_group(s, actor, group_id) == Err(ProtocolError::NotGroupMember)
                && delete_group(s, actor, group_id) == Err(ProtocolError::NotGroupMember)
                && run_trace(s, seq![Action::DeleteGroup { actor, group_id }]) == s
        ),
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && s.groups[group_id].created_by != actor) ==> (
            preview_delete_group(s, actor, group_id) == Err(ProtocolError::Forbidden)
                && delete_group(s, actor, group_id) == Err(ProtocolError::Forbidden)
                && run_trace(s, seq![Action::DeleteGroup { actor, group_id }]) == s
        ),
        (s.groups.contains_key(group_id) && s.groups[group_id].created_by != actor) ==> (
            delete_group(s, actor, group_id).is_err()
                && run_trace(s, seq![Action::DeleteGroup { actor, group_id }]) == s
        ),
        (s.groups.contains_key(group_id) && s.groups[group_id].created_by == actor) ==> (
            s.groups[group_id].members.contains(actor)
                && preview_delete_group(s, actor, group_id).is_ok()
                && delete_group(s, actor, group_id).is_ok()
        ),
{
    let actions = seq![Action::DeleteGroup { actor, group_id }];
    assert(actions.len() == 1);
    assert(actions.drop_last() =~= Seq::<Action>::empty());
    assert(actions.last() == Action::DeleteGroup { actor, group_id });
    assert(run_trace(s, actions.drop_last()) == s);
}

// ============================================================================
// 7. Gift Prices & Private Budget Arithmetic & Privacy Theorems
// ============================================================================

/// Helper: adding one present `ps.last()` updates `sum_subgroup_buckets_committed`
/// by `committed_cents_of(ps.last(), buyer)` iff its bucket is `Some(sg)` with `sg` in `sgs`.
pub proof fn lemma_sum_subgroup_buckets_committed_step(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    sgs: Seq<SubgroupId>,
)
    requires
        ps.len() > 0,
        no_dup_subgroups(sgs),
    ensures
        sum_subgroup_buckets_committed(s, ps, buyer, sgs)
            == sum_subgroup_buckets_committed(s, ps.drop_last(), buyer, sgs)
                + match present_bucket(s, ps.last()) {
                    Some(sg) => if seq_contains_sg(sgs, sg) {
                        committed_cents_of(ps.last(), buyer)
                    } else {
                        0nat
                    },
                    None => 0nat,
                },
    decreases sgs.len(),
{
    if sgs.len() > 0 {
        let prefix = sgs.drop_last();
        let last_sg = sgs.last();
        assert(no_dup_subgroups(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i] != prefix[j]
            by {
                assert(prefix[i] == sgs[i]);
                assert(prefix[j] == sgs[j]);
            }
        }
        lemma_sum_subgroup_buckets_committed_step(s, ps, buyer, prefix);
        match present_bucket(s, ps.last()) {
            Some(sg) => {
                if sg == last_sg {
                    assert(sgs[sgs.len() - 1] == sg);
                    assert(seq_contains_sg(sgs, sg));
                    assert(!seq_contains_sg(prefix, sg)) by {
                        if seq_contains_sg(prefix, sg) {
                            let i = choose|i: int| 0 <= i < prefix.len() && prefix[i] == sg;
                            assert(sgs[i] == prefix[i]);
                            assert(i != sgs.len() - 1);
                            assert(sgs[i] != sgs[sgs.len() - 1]);
                        }
                    }
                } else {
                    assert(seq_contains_sg(sgs, sg) == seq_contains_sg(prefix, sg)) by {
                        if seq_contains_sg(sgs, sg) {
                            let i = choose|i: int| 0 <= i < sgs.len() && sgs[i] == sg;
                            assert(i != sgs.len() - 1);
                            assert(prefix[i] == sgs[i]);
                        }
                        if seq_contains_sg(prefix, sg) {
                            let i = choose|i: int| 0 <= i < prefix.len() && prefix[i] == sg;
                            assert(sgs[i] == prefix[i]);
                        }
                    }
                }
            }
            None => {}
        }
    }
}

/// Helper: adding one present `ps.last()` updates `sum_subgroup_buckets_purchased`
/// by `purchased_cents_of(ps.last(), buyer)` iff its bucket is `Some(sg)` with `sg` in `sgs`.
pub proof fn lemma_sum_subgroup_buckets_purchased_step(
    s: SystemState,
    ps: Seq<Present>,
    buyer: UserId,
    sgs: Seq<SubgroupId>,
)
    requires
        ps.len() > 0,
        no_dup_subgroups(sgs),
    ensures
        sum_subgroup_buckets_purchased(s, ps, buyer, sgs)
            == sum_subgroup_buckets_purchased(s, ps.drop_last(), buyer, sgs)
                + match present_bucket(s, ps.last()) {
                    Some(sg) => if seq_contains_sg(sgs, sg) {
                        purchased_cents_of(ps.last(), buyer)
                    } else {
                        0nat
                    },
                    None => 0nat,
                },
    decreases sgs.len(),
{
    if sgs.len() > 0 {
        let prefix = sgs.drop_last();
        let last_sg = sgs.last();
        assert(no_dup_subgroups(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i] != prefix[j]
            by {
                assert(prefix[i] == sgs[i]);
                assert(prefix[j] == sgs[j]);
            }
        }
        lemma_sum_subgroup_buckets_purchased_step(s, ps, buyer, prefix);
        match present_bucket(s, ps.last()) {
            Some(sg) => {
                if sg == last_sg {
                    assert(sgs[sgs.len() - 1] == sg);
                    assert(seq_contains_sg(sgs, sg));
                    assert(!seq_contains_sg(prefix, sg)) by {
                        if seq_contains_sg(prefix, sg) {
                            let i = choose|i: int| 0 <= i < prefix.len() && prefix[i] == sg;
                            assert(sgs[i] == prefix[i]);
                            assert(i != sgs.len() - 1);
                            assert(sgs[i] != sgs[sgs.len() - 1]);
                        }
                    }
                } else {
                    assert(seq_contains_sg(sgs, sg) == seq_contains_sg(prefix, sg)) by {
                        if seq_contains_sg(sgs, sg) {
                            let i = choose|i: int| 0 <= i < sgs.len() && sgs[i] == sg;
                            assert(i != sgs.len() - 1);
                            assert(prefix[i] == sgs[i]);
                        }
                        if seq_contains_sg(prefix, sg) {
                            let i = choose|i: int| 0 <= i < prefix.len() && prefix[i] == sg;
                            assert(sgs[i] == prefix[i]);
                        }
                    }
                }
            }
            None => {}
        }
    }
}

/// Helper: for an empty sequence of presents, every subgroup bucket sum is 0.
proof fn lemma_sum_subgroup_buckets_empty(
    s: SystemState,
    buyer: UserId,
    sgs: Seq<SubgroupId>,
)
    ensures
        sum_subgroup_buckets_committed(s, Seq::empty(), buyer, sgs) == 0,
        sum_subgroup_buckets_purchased(s, Seq::empty(), buyer, sgs) == 0,
    decreases sgs.len(),
{
    if sgs.len() > 0 {
        lemma_sum_subgroup_buckets_empty(s, buyer, sgs.drop_last());
    }
}

/// Theorem 13a (Exact Budget Partition Sum Preservation — Committed):
/// Over any finite sequence of presents `ps` and any duplicate-free list `sgs`
/// covering all subgroup buckets assigned to presents in `ps`, the sum of
/// buyer `u`'s committed cents across all subgroup buckets PLUS the unassigned
/// (`None`) bucket EQUALS `total_committed_cents(ps, u)`!
pub proof fn lemma_budget_partition_sum_equals_total(
    s: SystemState,
    ps: Seq<Present>,
    u: UserId,
    sgs: Seq<SubgroupId>,
)
    requires
        no_dup_subgroups(sgs),
        forall|i: int|
            0 <= i < ps.len() ==> match present_bucket(s, #[trigger] ps[i]) {
                Some(sg) => seq_contains_sg(sgs, sg),
                None => true,
            },
    ensures
        sum_subgroup_buckets_committed(s, ps, u, sgs)
            + bucket_committed_cents(s, ps, u, None)
            == total_committed_cents(ps, u),
    decreases ps.len(),
{
    if ps.len() == 0 {
        assert(ps =~= Seq::empty());
        lemma_sum_subgroup_buckets_empty(s, u, sgs);
    } else {
        let prefix = ps.drop_last();
        assert forall|i: int|
            0 <= i < prefix.len() implies match present_bucket(s, #[trigger] prefix[i]) {
                Some(sg) => seq_contains_sg(sgs, sg),
                None => true,
            }
        by {
            assert(prefix[i] == ps[i]);
        }
        lemma_budget_partition_sum_equals_total(s, prefix, u, sgs);
        lemma_sum_subgroup_buckets_committed_step(s, ps, u, sgs);
        let last_idx = ps.len() - 1;
        assert(ps[last_idx] == ps.last());
        match present_bucket(s, ps.last()) {
            Some(sg) => {
                assert(present_bucket(s, ps[last_idx]) == Some(sg));
                assert(seq_contains_sg(sgs, sg));
            }
            None => {}
        }
    }
}

/// Theorem 13b (Exact Budget Partition Sum Preservation — Purchased):
pub proof fn lemma_budget_purchased_partition_sum_equals_total(
    s: SystemState,
    ps: Seq<Present>,
    u: UserId,
    sgs: Seq<SubgroupId>,
)
    requires
        no_dup_subgroups(sgs),
        forall|i: int|
            0 <= i < ps.len() ==> match present_bucket(s, #[trigger] ps[i]) {
                Some(sg) => seq_contains_sg(sgs, sg),
                None => true,
            },
    ensures
        sum_subgroup_buckets_purchased(s, ps, u, sgs)
            + bucket_purchased_cents(s, ps, u, None)
            == total_purchased_cents(ps, u),
    decreases ps.len(),
{
    if ps.len() == 0 {
        assert(ps =~= Seq::empty());
        lemma_sum_subgroup_buckets_empty(s, u, sgs);
    } else {
        let prefix = ps.drop_last();
        assert forall|i: int|
            0 <= i < prefix.len() implies match present_bucket(s, #[trigger] prefix[i]) {
                Some(sg) => seq_contains_sg(sgs, sg),
                None => true,
            }
        by {
            assert(prefix[i] == ps[i]);
        }
        lemma_budget_purchased_partition_sum_equals_total(s, prefix, u, sgs);
        lemma_sum_subgroup_buckets_purchased_step(s, ps, u, sgs);
        let last_idx = ps.len() - 1;
        assert(ps[last_idx] == ps.last());
        match present_bucket(s, ps.last()) {
            Some(sg) => {
                assert(present_bucket(s, ps[last_idx]) == Some(sg));
                assert(seq_contains_sg(sgs, sg));
            }
            None => {}
        }
    }
}

/// Theorem 13c (Well-Formed State Partition Coverage Corollary):
/// In any well-formed state `s`, if every present in `ps` is stored in `s.presents`
/// and `sgs` is a duplicate-free enumeration of `s.subgroups.dom()`, then every
/// present's subgroup bucket automatically lies in `sgs`, so exact partition sum
/// preservation holds for both committed and purchased totals.
pub proof fn lemma_budget_partition_sum_wf(
    s: SystemState,
    ps: Seq<Present>,
    u: UserId,
    sgs: Seq<SubgroupId>,
)
    requires
        wf(s),
        no_dup_subgroups(sgs),
        forall|sg: SubgroupId| #[trigger] s.subgroups.contains_key(sg) ==> seq_contains_sg(sgs, sg),
        forall|i: int|
            0 <= i < ps.len()
                ==> s.presents.contains_key(#[trigger] ps[i].id)
                    && s.presents[ps[i].id] == ps[i],
    ensures
        sum_subgroup_buckets_committed(s, ps, u, sgs)
            + bucket_committed_cents(s, ps, u, None)
            == total_committed_cents(ps, u),
        sum_subgroup_buckets_purchased(s, ps, u, sgs)
            + bucket_purchased_cents(s, ps, u, None)
            == total_purchased_cents(ps, u),
{
    assert forall|i: int|
        0 <= i < ps.len() implies match present_bucket(s, #[trigger] ps[i]) {
            Some(sg) => seq_contains_sg(sgs, sg),
            None => true,
        }
    by {
        let p = ps[i];
        assert(s.presents.contains_key(p.id));
        match present_bucket(s, p) {
            Some(sg) => {
                match p.target {
                    RecipientTarget::Subgroup(tsg) => {
                        assert(sg == tsg);
                        assert(s.subgroups.contains_key(sg));
                    }
                    RecipientTarget::AccountUser(user) => {
                        assert(user_subgroup_in_group(s, p.group_id, user) == Some(sg));
                        assert(s.subgroups.contains_key(sg));
                    }
                    RecipientTarget::ManagedPerson(mp) => {
                        assert(managed_person_subgroup(s, mp) == Some(sg));
                        assert(s.subgroups.contains_key(sg));
                    }
                }
            }
            None => {}
        }
    }
    lemma_budget_partition_sum_equals_total(s, ps, u, sgs);
    lemma_budget_purchased_partition_sum_equals_total(s, ps, u, sgs);
}

/// Theorem 14 (Purchased Never Exceeds Committed):
/// For any finite sequence of presents `ps`, any buyer `u`, and any bucket `b`:
/// `total_purchased_cents(ps, u) <= total_committed_cents(ps, u)` AND
/// `bucket_purchased_cents(s, ps, u, b) <= bucket_committed_cents(s, ps, u, b)`.
pub proof fn lemma_purchased_le_committed(
    s: SystemState,
    ps: Seq<Present>,
    u: UserId,
    bucket: Option<SubgroupId>,
)
    ensures
        total_purchased_cents(ps, u) <= total_committed_cents(ps, u),
        bucket_purchased_cents(s, ps, u, bucket) <= bucket_committed_cents(s, ps, u, bucket),
    decreases ps.len(),
{
    if ps.len() > 0 {
        lemma_purchased_le_committed(s, ps.drop_last(), u, bucket);
        assert(purchased_cents_of(ps.last(), u) <= committed_cents_of(ps.last(), u));
    }
}

/// Corollary: aggregate subgroup purchased sum never exceeds aggregate subgroup committed sum.
pub proof fn lemma_sum_subgroup_buckets_purchased_le_committed(
    s: SystemState,
    ps: Seq<Present>,
    u: UserId,
    sgs: Seq<SubgroupId>,
)
    ensures
        sum_subgroup_buckets_purchased(s, ps, u, sgs)
            <= sum_subgroup_buckets_committed(s, ps, u, sgs),
    decreases sgs.len(),
{
    if sgs.len() > 0 {
        lemma_sum_subgroup_buckets_purchased_le_committed(s, ps, u, sgs.drop_last());
        lemma_purchased_le_committed(s, ps, u, Some(sgs.last()));
    }
}

/// Theorem 15 (Exact Integer Budget Status Soundness):
/// Proves exact iff characterizations (matching production `src/domain/rules.rs`),
/// including the `(budget = 0, committed = 0) => Under` boundary, totality, mutual
/// exclusivity, and spending monotonicity with zero floating-point drift.
pub proof fn lemma_budget_status_soundness(budget: nat, committed: nat)
    ensures
        (budget_status(budget, committed) == BudgetStatus::Over) <==> (committed > budget),
        (budget_status(budget, committed) == BudgetStatus::Near)
            <==> (budget > 0 && committed <= budget && committed * 100 >= budget * 85),
        (budget_status(budget, committed) == BudgetStatus::Under)
            <==> ((budget == 0 && committed == 0) || (committed * 100 < budget * 85)),
        budget_status(0, 0) == BudgetStatus::Under,
        budget_status(0, 1) == BudgetStatus::Over,
        budget_status(budget, committed) == BudgetStatus::Over
            || budget_status(budget, committed) == BudgetStatus::Near
            || budget_status(budget, committed) == BudgetStatus::Under,
        forall|c2: nat| c2 >= committed ==> (
            (budget_status(budget, committed) == BudgetStatus::Over
                ==> budget_status(budget, c2) == BudgetStatus::Over)
            && (budget_status(budget, committed) == BudgetStatus::Near
                ==> budget_status(budget, c2) != BudgetStatus::Under)
        ),
{
    if committed > budget {
        assert(committed * 100 >= budget * 85);
    }
}

/// Theorem 16 (Private Budget Isolation):
/// `view_budget(s, group_id, owner, viewer)` returns `Some(...)` ONLY when
/// `viewer == owner`, and NO actor `actor != owner` can EVER view or mutate
/// `owner`'s private total budget or subgroup budgets.
pub proof fn lemma_budget_privacy_isolation(
    s: SystemState,
    group_id: GroupId,
    owner: UserId,
    viewer: UserId,
    total_budget: Option<nat>,
    sg_id: SubgroupId,
    limit_cents: nat,
)
    requires
        wf(s),
    ensures
        // 1. Read isolation: `Some` implies `viewer == owner` and stored owner matches
        view_budget(s, group_id, owner, viewer).is_some() ==> (
            viewer == owner
                && view_budget(s, group_id, owner, viewer).unwrap().owner == owner
        ),
        // 2. Non-owner read ALWAYS returns None
        viewer != owner ==> view_budget(s, group_id, owner, viewer).is_none(),
        // 3. Non-owner write ALWAYS fails (and yields NotBudgetOwner for group members)
        viewer != owner ==> set_total_budget(s, viewer, group_id, owner, total_budget).is_err(),
        viewer != owner ==> set_subgroup_budget(s, viewer, group_id, owner, sg_id, limit_cents).is_err(),
        (viewer != owner
            && s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(viewer))
            ==> (
                set_total_budget(s, viewer, group_id, owner, total_budget)
                    == Err(ProtocolError::NotBudgetOwner)
                && set_subgroup_budget(s, viewer, group_id, owner, sg_id, limit_cents)
                    == Err(ProtocolError::NotBudgetOwner)
            ),
{
}

// ============================================================================
// 8. Inductive System Invariant Preservation Across Every Transition
// ============================================================================

pub proof fn lemma_create_group_preserves_wf(
    s: SystemState,
    group_id: GroupId,
    creator: UserId,
)
    requires
        wf(s),
        create_group(s, group_id, creator).is_ok(),
    ensures
        wf(create_group(s, group_id, creator).unwrap()),
{
    let s_next = create_group(s, group_id, creator).unwrap();
    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            if g_id != group_id {
                assert(s.groups.contains_key(g_id));
                assert(s_next.groups[g_id] == s.groups[g_id]);
            } else {
                let g = s_next.groups[group_id];
                assert(g.admins.subset_of(g.members));
                assert(g.admin_reveal_own_claims.subset_of(g.admins));
            }
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(mp_id) implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(mp.group_id != group_id);
            assert(s_next.groups[mp.group_id] == s.groups[mp.group_id]);
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert(sg.group_id != group_id);
            assert(s_next.groups[sg.group_id] == s.groups[sg.group_id]);
        }
    }
    assert(wf_subgroup_partition(s_next));
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            assert(p.group_id != group_id);
            assert(s_next.groups[p.group_id] == s.groups[p.group_id]);
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(key.0 != group_id);
            assert(s_next.groups[key.0] == s.groups[key.0]);
        }
    }
}

pub proof fn lemma_join_group_preserves_wf(
    s: SystemState,
    group_id: GroupId,
    user: UserId,
)
    requires
        wf(s),
        join_group(s, group_id, user).is_ok(),
    ensures
        wf(join_group(s, group_id, user).unwrap()),
{
    let s_next = join_group(s, group_id, user).unwrap();
    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            assert(s.groups.contains_key(g_id));
            let old_g = s.groups[g_id];
            let g = s_next.groups[g_id];
            assert(old_g.members.contains(old_g.created_by));
            assert(old_g.admins.contains(old_g.created_by));
            assert(old_g.admins.subset_of(old_g.members));
            assert(old_g.admin_reveal_own_claims.subset_of(old_g.admins));
            assert(g.admins.subset_of(g.members)) by {
                assert forall|u: UserId| g.admins.contains(u) implies g.members.contains(u) by {
                    assert(old_g.admins.contains(u));
                    assert(old_g.members.contains(u));
                }
            }
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(mp_id) implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(s.groups[mp.group_id].members.contains(mp.created_by));
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert forall|u: UserId| #[trigger] sg.account_members.contains(u) implies
                s_next.groups[sg.group_id].members.contains(u)
            by {
                assert(s.groups[sg.group_id].members.contains(u));
            }
        }
    }
    assert(wf_subgroup_partition(s_next));
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            assert(s.groups[p.group_id].members.contains(p.created_by));
            match p.target {
                RecipientTarget::AccountUser(u) => {
                    assert(s.groups[p.group_id].members.contains(u));
                }
                RecipientTarget::ManagedPerson(_) => {}
                RecipientTarget::Subgroup(_) => {}
            }
            match p.claimed_by {
                Some(buyer) => {
                    assert(s.groups[p.group_id].members.contains(buyer));
                }
                None => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(s.groups[key.0].members.contains(key.1));
        }
    }
}

pub proof fn lemma_create_managed_person_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
)
    requires
        wf(s),
        create_managed_person(
            s,
            actor,
            group_id,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        ).is_ok(),
    ensures
        wf(
            create_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ).unwrap(),
        ),
{
    let s_next = create_managed_person(
        s,
        actor,
        group_id,
        mp_id,
        is_minor,
        has_email,
        parental_consent_attested,
    ).unwrap();
    assert(wf_managed_persons(s_next)) by {
        assert forall|k: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(k) implies {
            let mp = s_next.managed_persons[k];
            &&& mp.id == k
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            if k != mp_id {
                assert(s.managed_persons.contains_key(k));
                assert(s_next.managed_persons[k] == s.managed_persons[k]);
            }
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|m: ManagedPersonId|
                #[trigger] sg.managed_members.contains(m)
                    ==> s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert forall|m: ManagedPersonId| #[trigger] sg.managed_members.contains(m) implies
                s_next.managed_persons.contains_key(m) && s_next.managed_persons[m].group_id == sg.group_id
            by {
                assert(s.managed_persons.contains_key(m));
                assert(m != mp_id);
                assert(s_next.managed_persons[m] == s.managed_persons[m]);
            }
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(m) => {
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.target {
                RecipientTarget::ManagedPerson(m) => {
                    assert(s.managed_persons.contains_key(m));
                    assert(m != mp_id);
                    assert(s_next.managed_persons[m] == s.managed_persons[m]);
                }
                _ => {}
            }
        }
    }
}

pub proof fn lemma_update_managed_person_preserves_wf(
    s: SystemState,
    actor: UserId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
)
    requires
        wf(s),
        update_managed_person(
            s,
            actor,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        ).is_ok(),
    ensures
        wf(
            update_managed_person(
                s,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ).unwrap(),
        ),
{
    let s_next = update_managed_person(
        s,
        actor,
        mp_id,
        is_minor,
        has_email,
        parental_consent_attested,
    ).unwrap();
    assert(wf_managed_persons(s_next)) by {
        assert forall|k: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(k) implies {
            let mp = s_next.managed_persons[k];
            &&& mp.id == k
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            if k != mp_id {
                assert(s.managed_persons.contains_key(k));
                assert(s_next.managed_persons[k] == s.managed_persons[k]);
            }
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|m: ManagedPersonId|
                #[trigger] sg.managed_members.contains(m)
                    ==> s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert forall|m: ManagedPersonId| #[trigger] sg.managed_members.contains(m) implies
                s_next.managed_persons.contains_key(m) && s_next.managed_persons[m].group_id == sg.group_id
            by {
                assert(s.managed_persons.contains_key(m));
                if m == mp_id {
                    assert(s_next.managed_persons[m].group_id == s.managed_persons[m].group_id);
                } else {
                    assert(s_next.managed_persons[m] == s.managed_persons[m]);
                }
            }
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(m) => {
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.target {
                RecipientTarget::ManagedPerson(m) => {
                    assert(s.managed_persons.contains_key(m));
                    if m == mp_id {
                        assert(s_next.managed_persons[m].group_id == s.managed_persons[m].group_id);
                    } else {
                        assert(s_next.managed_persons[m] == s.managed_persons[m]);
                    }
                }
                _ => {}
            }
        }
    }
}

pub proof fn lemma_record_consent_preserves_wf(
    s: SystemState,
    actor: UserId,
    req_preferences: bool,
    req_external_media: bool,
    gpc_signal: bool,
    now: nat,
)
    requires
        wf(s),
    ensures
        record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now).is_ok(),
        wf(record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now).unwrap()),
{
    reveal(wf_consents_map);
    let s_next = record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now).unwrap();
    assert(wf_consents(s_next)) by {
        assert forall|u: UserId| #[trigger] s_next.consents.contains_key(u) implies {
            let c = s_next.consents[u];
            &&& c.necessary == true
            &&& (c.gpc_applied ==> (!c.preferences && !c.external_media))
        } by {
            if u != actor {
                assert(s.consents.contains_key(u));
                assert(s_next.consents[u] == s.consents[u]);
            }
        }
    }
}

pub proof fn lemma_create_subgroup_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
)
    requires
        wf(s),
        create_subgroup(s, actor, group_id, sg_id).is_ok(),
    ensures
        wf(create_subgroup(s, actor, group_id, sg_id).unwrap()),
{
    let s_next = create_subgroup(s, actor, group_id, sg_id).unwrap();
    assert(wf_subgroups(s_next)) by {
        assert forall|k: SubgroupId| #[trigger] s_next.subgroups.contains_key(k) implies {
            let sg = s_next.subgroups[k];
            &&& sg.id == k
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            if k != sg_id {
                assert(s.subgroups.contains_key(k));
                assert(s_next.subgroups[k] == s.subgroups[k]);
            }
        }
    }
    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(sg1 != sg_id);
            assert(sg2 != sg_id);
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(mp_id)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(mp_id)
            implies sg1 == sg2
        by {
            assert(sg1 != sg_id);
            assert(sg2 != sg_id);
            assert(s.subgroups[sg1].managed_members.contains(mp_id));
            assert(s.subgroups[sg2].managed_members.contains(mp_id));
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(tsg) => {
                    s_next.subgroups.contains_key(tsg)
                        && s_next.subgroups[tsg].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.target {
                RecipientTarget::Subgroup(tsg) => {
                    assert(s.subgroups.contains_key(tsg));
                    assert(tsg != sg_id);
                    assert(s_next.subgroups[tsg] == s.subgroups[tsg]);
                }
                _ => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|k_sg: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(k_sg)
                    ==> s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            let b = s.budgets[key];
            assert forall|k_sg: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(k_sg) implies
                s_next.subgroups.contains_key(k_sg) && s_next.subgroups[k_sg].group_id == key.0
            by {
                assert(s.subgroups.contains_key(k_sg));
                assert(k_sg != sg_id);
                assert(s_next.subgroups[k_sg] == s.subgroups[k_sg]);
            }
        }
    }
}

pub proof fn lemma_unassign_member_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    user: UserId,
)
    requires
        wf(s),
        unassign_member_from_subgroup(s, actor, group_id, sg_id, user).is_ok(),
    ensures
        wf(unassign_member_from_subgroup(s, actor, group_id, sg_id, user).unwrap()),
{
    let s_next = unassign_member_from_subgroup(s, actor, group_id, sg_id, user).unwrap();
    assert(wf_subgroups(s_next)) by {
        assert forall|k: SubgroupId| #[trigger] s_next.subgroups.contains_key(k) implies {
            let sg = s_next.subgroups[k];
            &&& sg.id == k
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(k));
            if k == sg_id {
                let sg = s_next.subgroups[sg_id];
                assert forall|u: UserId| #[trigger] sg.account_members.contains(u) implies
                    s_next.groups[sg.group_id].members.contains(u)
                by {
                    assert(s.subgroups[sg_id].account_members.contains(u));
                }
            }
        }
    }
    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(mp_id)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(mp_id)
            implies sg1 == sg2
        by {
            assert(s.subgroups[sg1].managed_members.contains(mp_id));
            assert(s.subgroups[sg2].managed_members.contains(mp_id));
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(tsg) => {
                    s_next.subgroups.contains_key(tsg)
                        && s_next.subgroups[tsg].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.claimed_by {
                Some(buyer) => {
                    match p.target {
                        RecipientTarget::Subgroup(tsg) => {
                            if tsg == sg_id {
                                assert(!s.subgroups[sg_id].account_members.contains(buyer));
                                assert(!s_next.subgroups[sg_id].account_members.contains(buyer));
                            } else {
                                assert(s_next.subgroups[tsg] == s.subgroups[tsg]);
                            }
                        }
                        _ => {}
                    }
                }
                None => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|k_sg: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(k_sg)
                    ==> s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            let b = s.budgets[key];
            assert forall|k_sg: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(k_sg) implies
                s_next.subgroups.contains_key(k_sg) && s_next.subgroups[k_sg].group_id == key.0
            by {
                assert(s.subgroups.contains_key(k_sg));
                assert(s.subgroups[k_sg].group_id == key.0);
            }
        }
    }
}

pub proof fn lemma_assign_managed_person_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    mp_id: ManagedPersonId,
)
    requires
        wf(s),
        assign_managed_person_to_subgroup(s, actor, group_id, sg_id, mp_id).is_ok(),
    ensures
        wf(assign_managed_person_to_subgroup(s, actor, group_id, sg_id, mp_id).unwrap()),
{
    let s_next = assign_managed_person_to_subgroup(s, actor, group_id, sg_id, mp_id).unwrap();
    assert(wf_subgroups(s_next)) by {
        assert forall|k: SubgroupId| #[trigger] s_next.subgroups.contains_key(k) implies {
            let sg = s_next.subgroups[k];
            &&& sg.id == k
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|m: ManagedPersonId|
                #[trigger] sg.managed_members.contains(m)
                    ==> s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(k));
            if k == sg_id {
                let sg = s_next.subgroups[sg_id];
                assert forall|m: ManagedPersonId| #[trigger] sg.managed_members.contains(m) implies
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id
                by {
                    if m != mp_id {
                        assert(s.subgroups[sg_id].managed_members.contains(m));
                    }
                }
            }
        }
    }
    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, m: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(m)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(m)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            if sg1 != sg2 {
                if sg1 == sg_id {
                    assert(s.subgroups[sg2].managed_members.contains(m));
                    if m == mp_id {
                        assert(exists|other_sg: SubgroupId|
                            #[trigger] s.subgroups.contains_key(other_sg)
                                && other_sg != sg_id
                                && s.subgroups[other_sg].managed_members.contains(mp_id));
                    } else {
                        assert(s.subgroups[sg1].managed_members.contains(m));
                    }
                } else if sg2 == sg_id {
                    assert(s.subgroups[sg1].managed_members.contains(m));
                    if m == mp_id {
                        assert(exists|other_sg: SubgroupId|
                            #[trigger] s.subgroups.contains_key(other_sg)
                                && other_sg != sg_id
                                && s.subgroups[other_sg].managed_members.contains(mp_id));
                    } else {
                        assert(s.subgroups[sg2].managed_members.contains(m));
                    }
                } else {
                    assert(s.subgroups[sg1].managed_members.contains(m));
                    assert(s.subgroups[sg2].managed_members.contains(m));
                }
            }
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(m) => {
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == p.group_id
                }
                RecipientTarget::Subgroup(tsg) => {
                    s_next.subgroups.contains_key(tsg)
                        && s_next.subgroups[tsg].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.target {
                RecipientTarget::Subgroup(tsg) => {
                    assert(s_next.subgroups[tsg].account_members == s.subgroups[tsg].account_members);
                }
                _ => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|k_sg: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(k_sg)
                    ==> s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            let b = s.budgets[key];
            assert forall|k_sg: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(k_sg) implies
                s_next.subgroups.contains_key(k_sg) && s_next.subgroups[k_sg].group_id == key.0
            by {
                assert(s.subgroups.contains_key(k_sg));
                assert(s.subgroups[k_sg].group_id == key.0);
            }
        }
    }
}

pub proof fn lemma_unassign_managed_person_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    sg_id: SubgroupId,
    mp_id: ManagedPersonId,
)
    requires
        wf(s),
        unassign_managed_person_from_subgroup(s, actor, group_id, sg_id, mp_id).is_ok(),
    ensures
        wf(unassign_managed_person_from_subgroup(s, actor, group_id, sg_id, mp_id).unwrap()),
{
    let s_next = unassign_managed_person_from_subgroup(s, actor, group_id, sg_id, mp_id).unwrap();
    assert(wf_subgroups(s_next)) by {
        assert forall|k: SubgroupId| #[trigger] s_next.subgroups.contains_key(k) implies {
            let sg = s_next.subgroups[k];
            &&& sg.id == k
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|m: ManagedPersonId|
                #[trigger] sg.managed_members.contains(m)
                    ==> s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(k));
            if k == sg_id {
                let sg = s_next.subgroups[sg_id];
                assert forall|m: ManagedPersonId| #[trigger] sg.managed_members.contains(m) implies
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == sg.group_id
                by {
                    assert(s.subgroups[sg_id].managed_members.contains(m));
                }
            }
        }
    }
    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, m: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(m)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(m)
            implies sg1 == sg2
        by {
            assert(s.subgroups[sg1].managed_members.contains(m));
            assert(s.subgroups[sg2].managed_members.contains(m));
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(m) => {
                    s_next.managed_persons.contains_key(m)
                        && s_next.managed_persons[m].group_id == p.group_id
                }
                RecipientTarget::Subgroup(tsg) => {
                    s_next.subgroups.contains_key(tsg)
                        && s_next.subgroups[tsg].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            match p.target {
                RecipientTarget::Subgroup(tsg) => {
                    assert(s_next.subgroups[tsg].account_members == s.subgroups[tsg].account_members);
                }
                _ => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|k_sg: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(k_sg)
                    ==> s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            let b = s.budgets[key];
            assert forall|k_sg: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(k_sg) implies
                s_next.subgroups.contains_key(k_sg) && s_next.subgroups[k_sg].group_id == key.0
            by {
                assert(s.subgroups.contains_key(k_sg));
                assert(s.subgroups[k_sg].group_id == key.0);
            }
        }
    }
}

pub proof fn lemma_add_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    target: RecipientTarget,
    content_id: ContentId,
    price_cents: Option<nat>,
)
    requires
        wf(s),
        add_present(s, actor, present_id, group_id, target, content_id, price_cents).is_ok(),
    ensures
        wf(add_present(s, actor, present_id, group_id, target, content_id, price_cents).unwrap()),
{
    let s_next =
        add_present(s, actor, present_id, group_id, target, content_id, price_cents).unwrap();
    assert(wf_presents(s_next)) by {
        assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.contains_key(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == q.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == q.group_id
                }
            }
            &&& match q.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, q, buyer)
                        && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != present_id {
                assert(s.presents.contains_key(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
            }
        }
    }
}

pub proof fn lemma_edit_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    new_content_id: ContentId,
    new_price_cents: Option<nat>,
)
    requires
        wf(s),
        edit_present(s, actor, present_id, new_content_id, new_price_cents).is_ok(),
    ensures
        wf(edit_present(s, actor, present_id, new_content_id, new_price_cents).unwrap()),
{
    let s_next = edit_present(s, actor, present_id, new_content_id, new_price_cents).unwrap();
    assert(wf_presents(s_next)) by {
        assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.contains_key(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == q.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == q.group_id
                }
            }
            &&& match q.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, q, buyer)
                        && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != present_id {
                assert(s.presents.contains_key(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
            }
        }
    }
}

pub proof fn lemma_remove_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
)
    requires
        wf(s),
        remove_present(s, actor, present_id).is_ok(),
    ensures
        wf(remove_present(s, actor, present_id).unwrap()),
{
    let s_next = remove_present(s, actor, present_id).unwrap();
    assert(wf_presents(s_next)) by {
        assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.contains_key(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == q.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == q.group_id
                }
            }
            &&& match q.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, q, buyer)
                        && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(q_id));
            assert(q_id != present_id);
            assert(s_next.presents[q_id] == s.presents[q_id]);
        }
    }
}

pub proof fn lemma_claim_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
)
    requires
        wf(s),
        claim_present(s, actor, present_id).is_ok(),
    ensures
        wf(claim_present(s, actor, present_id).unwrap()),
{
    lemma_claim_succeeds_only_when_unclaimed(s, actor, present_id);
}

pub proof fn lemma_unclaim_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
)
    requires
        wf(s),
        unclaim_present(s, actor, present_id).is_ok(),
    ensures
        wf(unclaim_present(s, actor, present_id).unwrap()),
{
    lemma_unclaim_authorization(s, actor, present_id);
}

pub proof fn lemma_mark_purchased_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    purchased: bool,
)
    requires
        wf(s),
        mark_purchased(s, actor, present_id, purchased).is_ok(),
    ensures
        wf(mark_purchased(s, actor, present_id, purchased).unwrap()),
{
    lemma_purchase_authorization(s, actor, present_id, purchased);
}

pub proof fn lemma_set_total_budget_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    owner: UserId,
    total_budget: Option<nat>,
)
    requires
        wf(s),
        set_total_budget(s, actor, group_id, owner, total_budget).is_ok(),
    ensures
        wf(set_total_budget(s, actor, group_id, owner, total_budget).unwrap()),
{
    let s_next = set_total_budget(s, actor, group_id, owner, total_budget).unwrap();
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            if key != (group_id, owner) {
                assert(s.budgets.contains_key(key));
                assert(s_next.budgets[key] == s.budgets[key]);
            } else if s.budgets.contains_key(key) {
                let old_b = s.budgets[key];
                assert forall|sg_id: SubgroupId|
                    #[trigger] s_next.budgets[key].subgroup_budgets.contains_key(sg_id)
                    implies s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0
                by {
                    assert(old_b.subgroup_budgets.contains_key(sg_id));
                }
            }
        }
    }
}

pub proof fn lemma_set_subgroup_budget_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    owner: UserId,
    sg_id: SubgroupId,
    limit_cents: nat,
)
    requires
        wf(s),
        set_subgroup_budget(s, actor, group_id, owner, sg_id, limit_cents).is_ok(),
    ensures
        wf(set_subgroup_budget(s, actor, group_id, owner, sg_id, limit_cents).unwrap()),
{
    let s_next = set_subgroup_budget(s, actor, group_id, owner, sg_id, limit_cents).unwrap();
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|k_sg: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(k_sg)
                    ==> s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0)
        } by {
            if key != (group_id, owner) {
                assert(s.budgets.contains_key(key));
                assert(s_next.budgets[key] == s.budgets[key]);
            } else {
                assert forall|k_sg: SubgroupId|
                    #[trigger] s_next.budgets[key].subgroup_budgets.contains_key(k_sg)
                    implies s_next.subgroups.contains_key(k_sg)
                        && s_next.subgroups[k_sg].group_id == key.0
                by {
                    if k_sg != sg_id {
                        assert(s.budgets.contains_key(key));
                        assert(s.budgets[key].subgroup_budgets.contains_key(k_sg));
                    }
                }
            }
        }
    }
}

/// Theorem 19 (Safe Group Deletion Preserves Well-Formedness, Leaves Zero Orphans &
/// Strictly Isolates All Other Groups):
/// When `delete_group(s, actor, group_id)` succeeds yielding `s_next`:
/// 1. `wf(s_next)` holds!
/// 2. `!s_next.groups.contains_key(group_id)`
/// 3. ZERO remaining subgroups, managed persons, presents, or budgets belong to `group_id`.
/// 4. Every OTHER group `g2 != group_id` and ALL its subgroups, managed persons, presents,
///    budgets, present projections, and budget views are 100% IDENTICAL between `s` and `s_next`.
pub proof fn lemma_delete_group_preserves_wf_and_isolates_other_groups(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
)
    requires
        wf(s),
        delete_group(s, actor, group_id).is_ok(),
    ensures
        ({
            let s_next = delete_group(s, actor, group_id).unwrap();
            &&& wf(s_next)
            &&& !s_next.groups.contains_key(group_id)
            // Zero orphaned records belonging to deleted group_id
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] s_next.managed_persons.contains_key(mp_id)
                    ==> s_next.managed_persons[mp_id].group_id != group_id)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] s_next.subgroups.contains_key(sg_id)
                    ==> s_next.subgroups[sg_id].group_id != group_id)
            &&& (forall|p_id: PresentId|
                #[trigger] s_next.presents.contains_key(p_id)
                    ==> s_next.presents[p_id].group_id != group_id)
            &&& (forall|key: (GroupId, UserId)|
                #[trigger] s_next.budgets.contains_key(key) ==> key.0 != group_id)
            // Strict cross-group isolation: every other group g2 != group_id is 100% identical
            &&& (forall|g2: GroupId|
                g2 != group_id ==> (
                    s_next.groups.contains_key(g2) == s.groups.contains_key(g2)
                        && (s.groups.contains_key(g2) ==> s_next.groups[g2] == s.groups[g2])
                ))
            &&& (forall|mp_id: ManagedPersonId|
                (s.managed_persons.contains_key(mp_id)
                    && s.managed_persons[mp_id].group_id != group_id)
                    <==> #[trigger] s_next.managed_persons.contains_key(mp_id))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] s_next.managed_persons.contains_key(mp_id)
                    ==> s_next.managed_persons[mp_id] == s.managed_persons[mp_id])
            &&& (forall|sg_id: SubgroupId|
                (s.subgroups.contains_key(sg_id)
                    && s.subgroups[sg_id].group_id != group_id)
                    <==> #[trigger] s_next.subgroups.contains_key(sg_id))
            &&& (forall|sg_id: SubgroupId|
                #[trigger] s_next.subgroups.contains_key(sg_id)
                    ==> s_next.subgroups[sg_id] == s.subgroups[sg_id])
            &&& (forall|p_id: PresentId|
                (s.presents.contains_key(p_id)
                    && s.presents[p_id].group_id != group_id)
                    <==> #[trigger] s_next.presents.contains_key(p_id))
            &&& (forall|p_id: PresentId|
                #[trigger] s_next.presents.contains_key(p_id)
                    ==> s_next.presents[p_id] == s.presents[p_id])
            &&& (forall|key: (GroupId, UserId)|
                (s.budgets.contains_key(key) && key.0 != group_id)
                    <==> #[trigger] s_next.budgets.contains_key(key))
            &&& (forall|key: (GroupId, UserId)|
                #[trigger] s_next.budgets.contains_key(key)
                    ==> s_next.budgets[key] == s.budgets[key])
            // Observational preservation for every other group
            &&& (forall|p_id: PresentId, viewer: UserId|
                s.presents.contains_key(p_id) && s.presents[p_id].group_id != group_id
                    ==> project_present(s_next, p_id, viewer) == project_present(s, p_id, viewer))
            &&& (forall|g2: GroupId, owner: UserId, viewer: UserId|
                g2 != group_id
                    ==> view_budget(s_next, g2, owner, viewer)
                        == view_budget(s, g2, owner, viewer))
        }),
{
    let s_next = delete_group(s, actor, group_id).unwrap();
    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            assert(g_id != group_id);
            assert(s.groups.contains_key(g_id));
            assert(s_next.groups[g_id] == s.groups[g_id]);
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId|
            #[trigger] s_next.managed_persons.contains_key(mp_id)
        implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(mp.group_id != group_id);
            assert(s_next.groups.contains_key(mp.group_id));
            assert(s_next.groups[mp.group_id] == s.groups[mp.group_id]);
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert(sg.group_id != group_id);
            assert(s_next.groups.contains_key(sg.group_id));
            assert(s_next.groups[sg.group_id] == s.groups[sg.group_id]);
            assert forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
            implies
                s_next.managed_persons.contains_key(mp_id)
                    && s_next.managed_persons[mp_id].group_id == sg.group_id
            by {
                assert(s.managed_persons.contains_key(mp_id));
                assert(s.managed_persons[mp_id].group_id == sg.group_id);
                assert(s.managed_persons[mp_id].group_id != group_id);
            }
        }
    }
    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1] == s_next.subgroups[sg1]);
            assert(s.subgroups[sg2] == s_next.subgroups[sg2]);
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(mp_id)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(mp_id)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1] == s_next.subgroups[sg1]);
            assert(s.subgroups[sg2] == s_next.subgroups[sg2]);
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            assert(p.group_id != group_id);
            assert(s_next.groups.contains_key(p.group_id));
            assert(s_next.groups[p.group_id] == s.groups[p.group_id]);
            match p.target {
                RecipientTarget::AccountUser(_) => {}
                RecipientTarget::ManagedPerson(mp_id) => {
                    assert(s.managed_persons.contains_key(mp_id));
                    assert(s.managed_persons[mp_id].group_id == p.group_id);
                    assert(s.managed_persons[mp_id].group_id != group_id);
                    assert(s_next.managed_persons.contains_key(mp_id));
                }
                RecipientTarget::Subgroup(sg_id) => {
                    assert(s.subgroups.contains_key(sg_id));
                    assert(s.subgroups[sg_id].group_id == p.group_id);
                    assert(s.subgroups[sg_id].group_id != group_id);
                    assert(s_next.subgroups.contains_key(sg_id));
                    assert(s_next.subgroups[sg_id] == s.subgroups[sg_id]);
                }
            }
            match p.claimed_by {
                Some(buyer) => {
                    assert(is_recipient(s_next, p, buyer) == is_recipient(s, p, buyer));
                }
                None => {}
            }
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(key.0 != group_id);
            assert(s_next.groups.contains_key(key.0));
            assert(s_next.groups[key.0] == s.groups[key.0]);
            let b = s.budgets[key];
            assert forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
            implies
                s_next.subgroups.contains_key(sg_id)
                    && s_next.subgroups[sg_id].group_id == key.0
            by {
                assert(s.subgroups.contains_key(sg_id));
                assert(s.subgroups[sg_id].group_id == key.0);
                assert(s.subgroups[sg_id].group_id != group_id);
            }
        }
    }
    assert forall|p_id: PresentId, viewer: UserId|
        s.presents.contains_key(p_id) && s.presents[p_id].group_id != group_id
        implies project_present(s_next, p_id, viewer) == project_present(s, p_id, viewer)
    by {
        let p = s.presents[p_id];
        assert(s_next.presents.contains_key(p_id));
        assert(s_next.presents[p_id] == p);
        assert(s_next.groups.contains_key(p.group_id));
        assert(s_next.groups[p.group_id] == s.groups[p.group_id]);
        match p.target {
            RecipientTarget::AccountUser(_) => {}
            RecipientTarget::ManagedPerson(_) => {}
            RecipientTarget::Subgroup(sg_id) => {
                assert(s.subgroups.contains_key(sg_id));
                assert(s.subgroups[sg_id].group_id == p.group_id);
                assert(s_next.subgroups.contains_key(sg_id));
                assert(s_next.subgroups[sg_id] == s.subgroups[sg_id]);
            }
        }
        assert(is_recipient(s_next, p, viewer) == is_recipient(s, p, viewer));
    }
    assert forall|g2: GroupId, owner: UserId, viewer: UserId|
        g2 != group_id
        implies view_budget(s_next, g2, owner, viewer) == view_budget(s, g2, owner, viewer)
    by {
        if s.groups.contains_key(g2) {
            assert(s_next.groups[g2] == s.groups[g2]);
        }
        if s.budgets.contains_key((g2, owner)) {
            assert(s_next.budgets.contains_key((g2, owner)));
            assert(s_next.budgets[(g2, owner)] == s.budgets[(g2, owner)]);
        }
    }
}

pub proof fn lemma_set_mail_preferences_preserves_wf(
    s: SystemState,
    user: UserId,
    prefs: MailPreferences,
)
    requires
        wf(s),
    ensures
        set_mail_preferences(s, user, prefs).is_ok(),
        wf(set_mail_preferences(s, user, prefs).unwrap()),
{
}

pub proof fn lemma_set_member_admin_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    target: UserId,
    make_admin: bool,
)
    requires
        wf(s),
        set_member_admin(s, actor, group_id, target, make_admin).is_ok(),
    ensures
        wf(set_member_admin(s, actor, group_id, target, make_admin).unwrap()),
{
    let s_next = set_member_admin(s, actor, group_id, target, make_admin).unwrap();
    let old_g = s.groups[group_id];
    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            assert(s.groups.contains_key(g_id));
            if g_id != group_id {
                assert(s_next.groups[g_id] == s.groups[g_id]);
            } else {
                let g = s_next.groups[group_id];
                assert(old_g.members.contains(old_g.created_by));
                assert(old_g.admins.contains(old_g.created_by));
                assert(old_g.admins.subset_of(old_g.members));
                assert(old_g.admin_reveal_own_claims.subset_of(old_g.admins));
                if make_admin {
                    assert(g.admins.contains(g.created_by));
                    assert(g.admins.subset_of(g.members)) by {
                        assert forall|u: UserId| g.admins.contains(u) implies g.members.contains(u)
                        by {
                            if u != target {
                                assert(old_g.admins.contains(u));
                                assert(old_g.members.contains(u));
                            }
                        }
                    }
                    assert(g.admin_reveal_own_claims.subset_of(g.admins)) by {
                        assert forall|u: UserId|
                            g.admin_reveal_own_claims.contains(u) implies g.admins.contains(u)
                        by {
                            assert(old_g.admin_reveal_own_claims.contains(u));
                            assert(old_g.admins.contains(u));
                        }
                    }
                } else {
                    assert(target != old_g.created_by);
                    assert(g.admins.contains(g.created_by));
                    assert(g.admins.subset_of(g.members)) by {
                        assert forall|u: UserId| g.admins.contains(u) implies g.members.contains(u)
                        by {
                            assert(old_g.admins.contains(u));
                            assert(old_g.members.contains(u));
                        }
                    }
                    assert(g.admin_reveal_own_claims.subset_of(g.admins)) by {
                        assert forall|u: UserId|
                            g.admin_reveal_own_claims.contains(u) implies g.admins.contains(u)
                        by {
                            assert(u != target);
                            assert(old_g.admin_reveal_own_claims.contains(u));
                            assert(old_g.admins.contains(u));
                        }
                    }
                }
            }
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId|
            #[trigger] s_next.managed_persons.contains_key(mp_id)
        implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(s_next.groups[mp.group_id].members == s.groups[mp.group_id].members);
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert(s_next.groups[sg.group_id].members == s.groups[sg.group_id].members);
        }
    }
    assert(wf_subgroup_partition(s_next));
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            assert(s_next.groups[p.group_id].members == s.groups[p.group_id].members);
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(s_next.groups[key.0].members == s.groups[key.0].members);
        }
    }
}

pub proof fn lemma_set_admin_reveal_own_claims_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    reveal: bool,
)
    requires
        wf(s),
        set_admin_reveal_own_claims(s, actor, group_id, reveal).is_ok(),
    ensures
        wf(set_admin_reveal_own_claims(s, actor, group_id, reveal).unwrap()),
{
    let s_next = set_admin_reveal_own_claims(s, actor, group_id, reveal).unwrap();
    let old_g = s.groups[group_id];
    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            assert(s.groups.contains_key(g_id));
            if g_id != group_id {
                assert(s_next.groups[g_id] == s.groups[g_id]);
            } else {
                let g = s_next.groups[group_id];
                assert(old_g.admins.contains(actor));
                assert(old_g.admin_reveal_own_claims.subset_of(old_g.admins));
                assert(g.admin_reveal_own_claims.subset_of(g.admins)) by {
                    assert forall|u: UserId|
                        g.admin_reveal_own_claims.contains(u) implies g.admins.contains(u)
                    by {
                        if u != actor {
                            assert(old_g.admin_reveal_own_claims.contains(u));
                            assert(old_g.admins.contains(u));
                        }
                    }
                }
            }
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId|
            #[trigger] s_next.managed_persons.contains_key(mp_id)
        implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(s_next.groups[mp.group_id].members == s.groups[mp.group_id].members);
        }
    }
    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let sg = s.subgroups[sg_id];
            assert(s_next.groups[sg.group_id].members == s.groups[sg.group_id].members);
        }
    }
    assert(wf_subgroup_partition(s_next));
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let p = s.presents[p_id];
            assert(s_next.groups[p.group_id].members == s.groups[p.group_id].members);
        }
    }
    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(s_next.groups[key.0].members == s.groups[key.0].members);
        }
    }
}

pub proof fn lemma_admin_add_member_preserves_wf(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    new_member: UserId,
)
    requires
        wf(s),
        admin_add_member(s, actor, group_id, new_member).is_ok(),
    ensures
        wf(admin_add_member(s, actor, group_id, new_member).unwrap()),
{
    assert(join_group(s, group_id, new_member).is_ok());
    assert(admin_add_member(s, actor, group_id, new_member).unwrap()
        == join_group(s, group_id, new_member).unwrap());
    lemma_join_group_preserves_wf(s, group_id, new_member);
}

pub proof fn lemma_admin_add_present_for_member_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    target_user: UserId,
    content_id: ContentId,
    price_cents: Option<nat>,
)
    requires
        wf(s),
        admin_add_present_for_member(
            s,
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        ).is_ok(),
    ensures
        wf(admin_add_present_for_member(
            s,
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        ).unwrap()),
{
    let s_next = admin_add_present_for_member(
        s,
        actor,
        present_id,
        group_id,
        target_user,
        content_id,
        price_cents,
    ).unwrap();
    assert(wf_presents(s_next)) by {
        assert forall|q_id: PresentId| #[trigger] s_next.presents.contains_key(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.contains_key(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == q.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == q.group_id
                }
            }
            &&& match q.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, q, buyer)
                        && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != present_id {
                assert(s.presents.contains_key(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
            }
        }
    }
}

/// Single-step inductive preservation theorem over ALL 25 protocol actions.
pub proof fn lemma_step_preserves_wf(s: SystemState, action: Action)
    requires
        wf(s),
        step(s, action).is_ok(),
    ensures
        wf(step(s, action).unwrap()),
{
    match action {
        Action::CreateGroup { group_id, creator } => {
            lemma_create_group_preserves_wf(s, group_id, creator);
        }
        Action::JoinGroup { group_id, user } => {
            lemma_join_group_preserves_wf(s, group_id, user);
        }
        Action::DeleteGroup { actor, group_id } => {
            lemma_delete_group_preserves_wf_and_isolates_other_groups(s, actor, group_id);
        }
        Action::CreateManagedPerson {
            actor,
            group_id,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        } => {
            lemma_create_managed_person_preserves_wf(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            );
        }
        Action::UpdateManagedPerson {
            actor,
            mp_id,
            is_minor,
            has_email,
            parental_consent_attested,
        } => {
            lemma_update_managed_person_preserves_wf(
                s,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            );
        }
        Action::CreateSubgroup { actor, group_id, sg_id } => {
            lemma_create_subgroup_preserves_wf(s, actor, group_id, sg_id);
        }
        Action::AssignMemberToSubgroup { actor, group_id, sg_id, user } => {
            lemma_subgroup_assignment_preserves_wf(s, actor, group_id, sg_id, user);
        }
        Action::UnassignMemberFromSubgroup { actor, group_id, sg_id, user } => {
            lemma_unassign_member_preserves_wf(s, actor, group_id, sg_id, user);
        }
        Action::AssignManagedPersonToSubgroup { actor, group_id, sg_id, mp_id } => {
            lemma_assign_managed_person_preserves_wf(s, actor, group_id, sg_id, mp_id);
        }
        Action::UnassignManagedPersonFromSubgroup { actor, group_id, sg_id, mp_id } => {
            lemma_unassign_managed_person_preserves_wf(s, actor, group_id, sg_id, mp_id);
        }
        Action::AddPresent { actor, present_id, group_id, target, content_id, price_cents } => {
            lemma_add_present_preserves_wf(
                s,
                actor,
                present_id,
                group_id,
                target,
                content_id,
                price_cents,
            );
        }
        Action::EditPresent { actor, present_id, new_content_id, new_price_cents } => {
            lemma_edit_present_preserves_wf(s, actor, present_id, new_content_id, new_price_cents);
        }
        Action::RemovePresent { actor, present_id } => {
            lemma_remove_present_preserves_wf(s, actor, present_id);
        }
        Action::ClaimPresent { actor, present_id } => {
            lemma_claim_present_preserves_wf(s, actor, present_id);
        }
        Action::UnclaimPresent { actor, present_id } => {
            lemma_unclaim_present_preserves_wf(s, actor, present_id);
        }
        Action::MarkPurchased { actor, present_id, purchased } => {
            lemma_mark_purchased_preserves_wf(s, actor, present_id, purchased);
        }
        Action::SetTotalBudget { actor, group_id, owner, total_budget } => {
            lemma_set_total_budget_preserves_wf(s, actor, group_id, owner, total_budget);
        }
        Action::SetSubgroupBudget { actor, group_id, owner, sg_id, limit_cents } => {
            lemma_set_subgroup_budget_preserves_wf(s, actor, group_id, owner, sg_id, limit_cents);
        }
        Action::SetMailPreferences { user, prefs } => {
            lemma_set_mail_preferences_preserves_wf(s, user, prefs);
        }
        Action::SetMemberAdmin { actor, group_id, target_user, make_admin } => {
            lemma_set_member_admin_preserves_wf(s, actor, group_id, target_user, make_admin);
        }
        Action::SetAdminRevealOwnClaims { actor, group_id, reveal } => {
            lemma_set_admin_reveal_own_claims_preserves_wf(s, actor, group_id, reveal);
        }
        Action::AdminAddMember { actor, group_id, new_member } => {
            lemma_admin_add_member_preserves_wf(s, actor, group_id, new_member);
        }
        Action::AdminAddPresentForMember {
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        } => {
            lemma_admin_add_present_for_member_preserves_wf(
                s,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                price_cents,
            );
        }
        Action::RecordConsent {
            actor,
            req_preferences,
            req_external_media,
            gpc_signal,
            now,
        } => {
            lemma_record_consent_preserves_wf(
                s,
                actor,
                req_preferences,
                req_external_media,
                gpc_signal,
                now,
            );
        }
        Action::EraseUserAccount { actor } => {
            lemma_gdpr_art17_erasure_preserves_wf_and_leaves_zero_residuals(s, actor);
        }
    }
}

/// Multi-step trace induction theorem:
/// Starting from `init_state()`, ANY arbitrary sequence of protocol actions across
/// groups, managed persons, subgroups, presents, claims, purchases, budgets, and
/// mail preferences yields a well-formed state satisfying all generalized privacy,
/// exclusivity, exclusive subgroup partitioning, price bound, budget isolation, and
/// email Surprise Shield invariants.
pub proof fn lemma_trace_preserves_wf(actions: Seq<Action>)
    ensures
        wf(run_trace(init_state(), actions)),
    decreases actions.len(),
{
    if actions.len() == 0 {
        lemma_init_state_wf();
    } else {
        lemma_trace_preserves_wf(actions.drop_last());
        let prev = run_trace(init_state(), actions.drop_last());
        match step(prev, actions.last()) {
            Ok(_) => {
                lemma_step_preserves_wf(prev, actions.last());
            }
            Err(_) => {}
        }
    }
}

// ============================================================================
// 8b. Formal Proofs of Third-Party Email Notification & Delivery Log Protocol
//     (Theorems 20–24)
// ============================================================================

/// Helper: every entry returned by `personal_mail_log_view(logs, viewer)` is owned by `viewer`.
pub proof fn lemma_personal_mail_log_view_only_owner(
    logs: Seq<MailDeliveryLogEntry>,
    viewer: UserId,
)
    ensures
        forall|i: int|
            0 <= i < personal_mail_log_view(logs, viewer).len()
                ==> (#[trigger] personal_mail_log_view(logs, viewer)[i]).owner == viewer,
    decreases logs.len(),
{
    if logs.len() > 0 {
        lemma_personal_mail_log_view_only_owner(logs.drop_last(), viewer);
    }
}

/// Helper: `personal_mail_log_view` distributes over sequence concatenation (`+`).
pub proof fn lemma_personal_mail_log_view_concat(
    a: Seq<MailDeliveryLogEntry>,
    b: Seq<MailDeliveryLogEntry>,
    viewer: UserId,
)
    ensures
        personal_mail_log_view(a + b, viewer)
            =~= personal_mail_log_view(a, viewer) + personal_mail_log_view(b, viewer),
    decreases b.len(),
{
    if b.len() == 0 {
        assert(a + b =~= a);
    } else {
        let b_prefix = b.drop_last();
        assert((a + b).drop_last() =~= a + b_prefix);
        assert((a + b).last() == b.last());
        lemma_personal_mail_log_view_concat(a, b_prefix, viewer);
        if b.last().owner == viewer {
            assert((personal_mail_log_view(a, viewer) + personal_mail_log_view(b_prefix, viewer))
                .push(b.last())
                =~= personal_mail_log_view(a, viewer)
                    + personal_mail_log_view(b_prefix, viewer).push(b.last()));
        }
    }
}

/// Helper: if no entry in `entries` is owned by `viewer`, `personal_mail_log_view` is empty.
pub proof fn lemma_personal_mail_log_view_no_owner(
    entries: Seq<MailDeliveryLogEntry>,
    viewer: UserId,
)
    requires
        forall|i: int| 0 <= i < entries.len() ==> (#[trigger] entries[i]).owner != viewer,
    ensures
        personal_mail_log_view(entries, viewer) =~= Seq::<MailDeliveryLogEntry>::empty(),
    decreases entries.len(),
{
    if entries.len() > 0 {
        let prefix = entries.drop_last();
        assert forall|i: int| 0 <= i < prefix.len() implies (#[trigger] prefix[i]).owner != viewer by {
            assert(prefix[i] == entries[i]);
        }
        lemma_personal_mail_log_view_no_owner(prefix, viewer);
        assert(entries.last() == entries[entries.len() - 1]);
        assert(entries.last().owner != viewer);
    }
}

/// Helper: every entry emitted by `emit_present_event_mail_logs` has its `owner`
/// strictly in `mail_recipients_for_present_event(s, actor, present_id, kind)`.
pub proof fn lemma_emit_present_event_mail_logs_owners_in_recipients(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    kind: MailEventKind,
    candidate_users: Seq<UserId>,
)
    ensures
        ({
            let emitted = emit_present_event_mail_logs(s, actor, present_id, kind, candidate_users);
            forall|i: int|
                0 <= i < emitted.len() ==> {
                    let e = #[trigger] emitted[i];
                    &&& mail_recipients_for_present_event(s, actor, present_id, kind)
                        .contains(e.owner)
                    &&& e.owner != actor
                    &&& e.kind == kind
                    &&& e.subject_present == Some(present_id)
                }
        }),
    decreases candidate_users.len(),
{
    if s.presents.contains_key(present_id) && candidate_users.len() > 0 {
        lemma_emit_present_event_mail_logs_owners_in_recipients(
            s,
            actor,
            present_id,
            kind,
            candidate_users.drop_last(),
        );
    }
}

/// Helper: when two states share the same group_id and recipient set for a present event,
/// `emit_present_event_mail_logs` produces identical log sequences.
pub proof fn lemma_emit_present_event_mail_logs_eq_when_recipients_eq(
    s1: SystemState,
    s2: SystemState,
    actor: UserId,
    present_id: PresentId,
    kind: MailEventKind,
    candidate_users: Seq<UserId>,
)
    requires
        s1.presents.contains_key(present_id) == s2.presents.contains_key(present_id),
        s1.presents.contains_key(present_id)
            ==> s1.presents[present_id].group_id == s2.presents[present_id].group_id,
        mail_recipients_for_present_event(s1, actor, present_id, kind)
            =~= mail_recipients_for_present_event(s2, actor, present_id, kind),
    ensures
        emit_present_event_mail_logs(s1, actor, present_id, kind, candidate_users)
            == emit_present_event_mail_logs(s2, actor, present_id, kind, candidate_users),
    decreases candidate_users.len(),
{
    if s1.presents.contains_key(present_id) && candidate_users.len() > 0 {
        lemma_emit_present_event_mail_logs_eq_when_recipients_eq(
            s1,
            s2,
            actor,
            present_id,
            kind,
            candidate_users.drop_last(),
        );
    }
}

/// Theorem 20 (Mail Surprise Shield — Recipient Never Notified):
/// For ANY well-formed state `s`, ANY present `p_id`, ANY `actor`, and ANY user `u`
/// satisfying `is_recipient(s, s.presents[p_id], u)` (covering BOTH `AccountUser(u)`
/// personal wishes AND `Subgroup(sg)` shared wishes where `u` is in `sg.account_members`):
/// - `u` is NEVER in `mail_recipients_for_present_event(s, actor, p_id, ClaimedWishEdited)`.
/// - `u` is NEVER in `mail_recipients_for_present_event(s, actor, p_id, ClaimedWishRemoved)`.
/// - `u` is NEVER in `mail_recipients_for_present_event(s, actor, p_id, ClaimReleased)`.
/// - In fact, for ANY claim-revealing `MailEventKind`, `u` is NEVER notified and ZERO
///   emitted delivery log entries are ever owned by `u`.
pub proof fn lemma_mail_surprise_shield_recipient_never_notified(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    u: UserId,
    candidate_users: Seq<UserId>,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        is_recipient(s, s.presents[p_id], u),
    ensures
        !mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimedWishEdited,
        ).contains(u),
        !mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimedWishRemoved,
        ).contains(u),
        !mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimReleased,
        ).contains(u),
        forall|kind: MailEventKind|
            kind_reveals_claim_info(kind)
                ==> !mail_recipients_for_present_event(s, actor, p_id, kind).contains(u),
        personal_mail_log_view(
            emit_present_event_mail_logs(
                s,
                actor,
                p_id,
                MailEventKind::ClaimedWishEdited,
                candidate_users,
            ),
            u,
        ) == Seq::<MailDeliveryLogEntry>::empty(),
        personal_mail_log_view(
            emit_present_event_mail_logs(
                s,
                actor,
                p_id,
                MailEventKind::ClaimedWishRemoved,
                candidate_users,
            ),
            u,
        ) == Seq::<MailDeliveryLogEntry>::empty(),
        personal_mail_log_view(
            emit_present_event_mail_logs(
                s,
                actor,
                p_id,
                MailEventKind::ClaimReleased,
                candidate_users,
            ),
            u,
        ) == Seq::<MailDeliveryLogEntry>::empty(),
{
    let e_edit = emit_present_event_mail_logs(
        s,
        actor,
        p_id,
        MailEventKind::ClaimedWishEdited,
        candidate_users,
    );
    lemma_emit_present_event_mail_logs_owners_in_recipients(
        s,
        actor,
        p_id,
        MailEventKind::ClaimedWishEdited,
        candidate_users,
    );
    assert forall|i: int| 0 <= i < e_edit.len() implies (#[trigger] e_edit[i]).owner != u by {
        assert(mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimedWishEdited,
        ).contains(e_edit[i].owner));
    }
    lemma_personal_mail_log_view_no_owner(e_edit, u);

    let e_rem = emit_present_event_mail_logs(
        s,
        actor,
        p_id,
        MailEventKind::ClaimedWishRemoved,
        candidate_users,
    );
    lemma_emit_present_event_mail_logs_owners_in_recipients(
        s,
        actor,
        p_id,
        MailEventKind::ClaimedWishRemoved,
        candidate_users,
    );
    assert forall|i: int| 0 <= i < e_rem.len() implies (#[trigger] e_rem[i]).owner != u by {
        assert(mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimedWishRemoved,
        ).contains(e_rem[i].owner));
    }
    lemma_personal_mail_log_view_no_owner(e_rem, u);

    let e_rel = emit_present_event_mail_logs(
        s,
        actor,
        p_id,
        MailEventKind::ClaimReleased,
        candidate_users,
    );
    lemma_emit_present_event_mail_logs_owners_in_recipients(
        s,
        actor,
        p_id,
        MailEventKind::ClaimReleased,
        candidate_users,
    );
    assert forall|i: int| 0 <= i < e_rel.len() implies (#[trigger] e_rel[i]).owner != u by {
        assert(mail_recipients_for_present_event(
            s,
            actor,
            p_id,
            MailEventKind::ClaimReleased,
        ).contains(e_rel[i].owner));
    }
    lemma_personal_mail_log_view_no_owner(e_rel, u);
}

/// Theorem 21 (Mail Opt-Out Respected):
/// If `!user_mail_prefs(s, u).all_emails_enabled` OR the event's category flag is
/// `false` (`!mail_event_category_enabled(user_mail_prefs(s, u), kind)`), then
/// `should_deliver_auto_mail` is `false` and `u` is NEVER in
/// `mail_recipients_for_present_event` or `mail_recipients_for_group_event` for any
/// automatic notification.
pub proof fn lemma_mail_opt_out_respected(
    s: SystemState,
    u: UserId,
    kind: MailEventKind,
)
    requires
        !user_mail_prefs(s, u).all_emails_enabled
            || !mail_event_category_enabled(user_mail_prefs(s, u), kind),
    ensures
        !should_deliver_auto_mail(user_mail_prefs(s, u), kind),
        forall|actor: UserId, p_id: PresentId|
            !mail_recipients_for_present_event(s, actor, p_id, kind).contains(u),
        forall|actor: UserId, group_id: GroupId|
            !mail_recipients_for_group_event(s, actor, group_id, kind).contains(u),
{
    assert(!should_deliver_auto_mail(user_mail_prefs(s, u), kind));
    assert forall|actor: UserId, p_id: PresentId|
        !mail_recipients_for_present_event(s, actor, p_id, kind).contains(u)
    by {
        if s.presents.contains_key(p_id) {
            let p = s.presents[p_id];
            if s.groups.contains_key(p.group_id) {
                match kind {
                    MailEventKind::ClaimedWishEdited | MailEventKind::ClaimedWishRemoved => {
                        match p.claimed_by {
                            Some(buyer) => {
                                if buyer == u {
                                    assert(!should_deliver_auto_mail(
                                        user_mail_prefs(s, buyer),
                                        kind,
                                    ));
                                }
                            }
                            None => {}
                        }
                    }
                    MailEventKind::ClaimReleased | MailEventKind::WishAdded => {}
                    _ => {}
                }
            }
        }
    }
    assert forall|actor: UserId, group_id: GroupId|
        !mail_recipients_for_group_event(s, actor, group_id, kind).contains(u)
    by {
        if s.groups.contains_key(group_id) {
            let g = s.groups[group_id];
            match kind {
                MailEventKind::MemberJoined => {
                    if g.created_by == u {
                        assert(!should_deliver_auto_mail(
                            user_mail_prefs(s, g.created_by),
                            MailEventKind::MemberJoined,
                        ));
                    }
                }
                MailEventKind::GroupDeleted => {}
                _ => {}
            }
        }
    }
}

/// Corollary (Organizer-Only MemberJoined Notification):
/// `MemberJoined` notifies strictly the circle organizer `g.created_by` (never non-organizer
/// members and never the joining `actor`), and only when `g.created_by` is a member and
/// opted in via `should_deliver_auto_mail`.
pub proof fn lemma_member_joined_notifies_organizer_only(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    u: UserId,
)
    ensures
        mail_recipients_for_group_event(s, actor, group_id, MailEventKind::MemberJoined).contains(u)
            <==> (s.groups.contains_key(group_id)
                && u == s.groups[group_id].created_by
                && u != actor
                && s.groups[group_id].members.contains(u)
                && should_deliver_auto_mail(user_mail_prefs(s, u), MailEventKind::MemberJoined)),
{
}

/// Theorem 22 (Mail Activity Log Surprise-Shield Non-Interference):
/// For any two well-formed states `s1` and `s2` differing ONLY in `claimed_by`/`purchased`
/// on a present `p_id` where `is_recipient(s1, s1.presents[p_id], viewer)` (covering BOTH
/// personal `AccountUser(viewer)` wishes AND `Subgroup(sg)` shared wishes):
/// 1. Emitting `ClaimedWishEdited`, `ClaimedWishRemoved`, or `ClaimReleased` mail activity
///    entries produces ZERO entries visible to `viewer` in both `s1` and `s2`.
/// 2. Appending those emitted logs onto ANY existing `base_logs` produces the EXACT SAME
///    `personal_mail_log_view(..., viewer)` (equal to `personal_mail_log_view(base_logs, viewer)`).
/// 3. In fact, across EVERY present `q_id` and EVERY `MailEventKind` in the entire system,
///    `personal_mail_log_view(base_logs + emit_present_event_mail_logs(s1, ...), viewer)`
///    is 100% IDENTICAL to `personal_mail_log_view(base_logs + emit_present_event_mail_logs(s2, ...), viewer)`!
/// Proves ZERO side-channel leakage to recipients via mail delivery logs.
pub proof fn lemma_mail_activity_log_surprise_shield_non_interference(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    viewer: UserId,
    actor: UserId,
    kind: MailEventKind,
    base_logs: Seq<MailDeliveryLogEntry>,
    candidate_users: Seq<UserId>,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], viewer),
    ensures
        is_recipient(s2, s2.presents[p_id], viewer),
        (kind == MailEventKind::ClaimedWishEdited
            || kind == MailEventKind::ClaimedWishRemoved
            || kind == MailEventKind::ClaimReleased) ==> (
            personal_mail_log_view(
                emit_present_event_mail_logs(s1, actor, p_id, kind, candidate_users),
                viewer,
            ) == Seq::<MailDeliveryLogEntry>::empty()
                && personal_mail_log_view(
                    emit_present_event_mail_logs(s2, actor, p_id, kind, candidate_users),
                    viewer,
                ) == Seq::<MailDeliveryLogEntry>::empty()
                && personal_mail_log_view(
                    base_logs
                        + emit_present_event_mail_logs(s1, actor, p_id, kind, candidate_users),
                    viewer,
                ) == personal_mail_log_view(base_logs, viewer)
        ),
        personal_mail_log_view(
            base_logs + emit_present_event_mail_logs(s1, actor, p_id, kind, candidate_users),
            viewer,
        ) == personal_mail_log_view(
            base_logs + emit_present_event_mail_logs(s2, actor, p_id, kind, candidate_users),
            viewer,
        ),
        forall|q_id: PresentId|
            personal_mail_log_view(
                base_logs + emit_present_event_mail_logs(s1, actor, q_id, kind, candidate_users),
                viewer,
            ) == personal_mail_log_view(
                base_logs + emit_present_event_mail_logs(s2, actor, q_id, kind, candidate_users),
                viewer,
            ),
{
    assert(is_recipient(s2, s2.presents[p_id], viewer));

    if kind == MailEventKind::ClaimedWishEdited
        || kind == MailEventKind::ClaimedWishRemoved
        || kind == MailEventKind::ClaimReleased
    {
        let e1 = emit_present_event_mail_logs(s1, actor, p_id, kind, candidate_users);
        let e2 = emit_present_event_mail_logs(s2, actor, p_id, kind, candidate_users);
        lemma_mail_surprise_shield_recipient_never_notified(
            s1,
            actor,
            p_id,
            viewer,
            candidate_users,
        );
        lemma_mail_surprise_shield_recipient_never_notified(
            s2,
            actor,
            p_id,
            viewer,
            candidate_users,
        );
        lemma_personal_mail_log_view_concat(base_logs, e1, viewer);
        lemma_personal_mail_log_view_concat(base_logs, e2, viewer);
        assert(personal_mail_log_view(e1, viewer) == Seq::<MailDeliveryLogEntry>::empty());
        assert(personal_mail_log_view(e2, viewer) == Seq::<MailDeliveryLogEntry>::empty());
        assert(personal_mail_log_view(base_logs, viewer) + Seq::<MailDeliveryLogEntry>::empty()
            =~= personal_mail_log_view(base_logs, viewer));
        assert(personal_mail_log_view(base_logs + e1, viewer)
            == personal_mail_log_view(base_logs, viewer));
        assert(personal_mail_log_view(base_logs + e2, viewer)
            == personal_mail_log_view(base_logs, viewer));
    }

    assert forall|q_id: PresentId|
        personal_mail_log_view(
            base_logs + emit_present_event_mail_logs(s1, actor, q_id, kind, candidate_users),
            viewer,
        ) == personal_mail_log_view(
            base_logs + emit_present_event_mail_logs(s2, actor, q_id, kind, candidate_users),
            viewer,
        )
    by {
        let e1 = emit_present_event_mail_logs(s1, actor, q_id, kind, candidate_users);
        let e2 = emit_present_event_mail_logs(s2, actor, q_id, kind, candidate_users);
        if q_id != p_id {
            assert(s1.presents.contains_key(q_id) == s2.presents.contains_key(q_id));
            if s1.presents.contains_key(q_id) {
                assert(s1.presents[q_id] == s2.presents[q_id]);
                assert(mail_recipients_for_present_event(s1, actor, q_id, kind)
                    =~= mail_recipients_for_present_event(s2, actor, q_id, kind));
            } else {
                assert(mail_recipients_for_present_event(s1, actor, q_id, kind)
                    =~= mail_recipients_for_present_event(s2, actor, q_id, kind));
            }
            lemma_emit_present_event_mail_logs_eq_when_recipients_eq(
                s1,
                s2,
                actor,
                q_id,
                kind,
                candidate_users,
            );
            assert(e1 == e2);
        } else if kind == MailEventKind::ClaimedWishEdited
            || kind == MailEventKind::ClaimedWishRemoved
            || kind == MailEventKind::ClaimReleased
        {
            lemma_mail_surprise_shield_recipient_never_notified(
                s1,
                actor,
                p_id,
                viewer,
                candidate_users,
            );
            lemma_mail_surprise_shield_recipient_never_notified(
                s2,
                actor,
                p_id,
                viewer,
                candidate_users,
            );
            lemma_personal_mail_log_view_concat(base_logs, e1, viewer);
            lemma_personal_mail_log_view_concat(base_logs, e2, viewer);
            assert(personal_mail_log_view(e1, viewer) == Seq::<MailDeliveryLogEntry>::empty());
            assert(personal_mail_log_view(e2, viewer) == Seq::<MailDeliveryLogEntry>::empty());
            assert(personal_mail_log_view(base_logs, viewer)
                + Seq::<MailDeliveryLogEntry>::empty()
                =~= personal_mail_log_view(base_logs, viewer));
        } else {
            // WishAdded and all non-present kinds do not inspect claimed_by/purchased.
            assert(mail_recipients_for_present_event(s1, actor, p_id, kind)
                =~= mail_recipients_for_present_event(s2, actor, p_id, kind));
            lemma_emit_present_event_mail_logs_eq_when_recipients_eq(
                s1,
                s2,
                actor,
                p_id,
                kind,
                candidate_users,
            );
            assert(e1 == e2);
        }
    }
}

/// Theorem 23 (Shopping List Mail Self-Only & Surprise-Shield Blind):
/// For any well-formed state `s`, any `actor`, and any `group_id`:
/// 1. Non-existent groups fail with `GroupNotFound`; non-members fail with `NotGroupMember`.
/// 2. When `build_shopping_list_mail(s, actor, group_id)` succeeds with `Ok(mail)`:
///    - Addressed strictly to `actor` (`mail.recipient == actor` and `mail.log_entry.owner == actor`),
///      and invisible in any other user's `personal_mail_log_view`.
///    - Includes ONLY presents in `group_id` where `p.claimed_by == Some(actor)`.
///    - By `wf(s)`, for EVERY included present `p_id`, `!is_recipient(s, s.presents[p_id], actor)`
///      (NEVER spoils `actor`'s personal OR subgroup wishes!).
///    - NEVER includes any present claimed by another buyer `b != actor` or unclaimed.
/// 3. Non-interference: for any well-formed `s2` differing from `s` ONLY in claim status
///    of a present `spoil_p_id` where `is_recipient(s, s.presents[spoil_p_id], actor)`,
///    `build_shopping_list_mail(s, actor, group_id) == build_shopping_list_mail(s2, actor, group_id)`.
pub proof fn lemma_shopping_list_mail_self_only_and_blind(
    s: SystemState,
    s2: SystemState,
    actor: UserId,
    group_id: GroupId,
    spoil_p_id: PresentId,
)
    requires
        wf(s),
    ensures
        !s.groups.contains_key(group_id)
            ==> build_shopping_list_mail(s, actor, group_id) == Err(ProtocolError::GroupNotFound),
        (s.groups.contains_key(group_id) && !s.groups[group_id].members.contains(actor))
            ==> build_shopping_list_mail(s, actor, group_id) == Err(ProtocolError::NotGroupMember),
        (s.groups.contains_key(group_id) && s.groups[group_id].members.contains(actor)) ==> ({
            let res = build_shopping_list_mail(s, actor, group_id);
            &&& res.is_ok()
            &&& ({
                let mail = res.unwrap();
                &&& mail.recipient == actor
                &&& mail.log_entry.owner == actor
                &&& (forall|other: UserId|
                    other != actor ==> personal_mail_log_view(seq![mail.log_entry], other)
                        == Seq::<MailDeliveryLogEntry>::empty())
                &&& (forall|p_id: PresentId|
                    #[trigger] mail.included_presents.contains(p_id) ==> (
                        s.presents.contains_key(p_id)
                            && s.presents[p_id].group_id == group_id
                            && s.presents[p_id].claimed_by == Some(actor)
                            && !is_recipient(s, s.presents[p_id], actor)
                    ))
                &&& (forall|p_id: PresentId|
                    #[trigger] s.presents.contains_key(p_id)
                        && s.presents[p_id].claimed_by != Some(actor)
                        ==> !mail.included_presents.contains(p_id))
            })
        }),
        (wf(s2)
            && states_differ_only_in_claim_status(s, s2, spoil_p_id)
            && is_recipient(s, s.presents[spoil_p_id], actor))
            ==> build_shopping_list_mail(s, actor, group_id)
                == build_shopping_list_mail(s2, actor, group_id),
{
    if s.groups.contains_key(group_id) && s.groups[group_id].members.contains(actor) {
        let mail = build_shopping_list_mail(s, actor, group_id).unwrap();
        assert forall|other: UserId|
            other != actor implies personal_mail_log_view(seq![mail.log_entry], other)
                == Seq::<MailDeliveryLogEntry>::empty()
        by {
            let singleton = seq![mail.log_entry];
            assert forall|i: int| 0 <= i < singleton.len() implies (#[trigger] singleton[i]).owner != other by {
                assert(i == 0);
                assert(singleton[0] == mail.log_entry);
            }
            lemma_personal_mail_log_view_no_owner(singleton, other);
        }
        assert forall|p_id: PresentId|
            #[trigger] mail.included_presents.contains(p_id) implies (
                s.presents.contains_key(p_id)
                    && s.presents[p_id].group_id == group_id
                    && s.presents[p_id].claimed_by == Some(actor)
                    && !is_recipient(s, s.presents[p_id], actor)
            )
        by {
            assert(s.presents.contains_key(p_id));
            assert(s.presents[p_id].claimed_by == Some(actor));
            assert(!is_recipient(s, s.presents[p_id], actor));
        }
    }
    if wf(s2)
        && states_differ_only_in_claim_status(s, s2, spoil_p_id)
        && is_recipient(s, s.presents[spoil_p_id], actor)
    {
        assert(is_recipient(s2, s2.presents[spoil_p_id], actor));
        if s.groups.contains_key(group_id) && s.groups[group_id].members.contains(actor) {
            assert(shopping_list_mail_presents(s, actor, group_id)
                =~= shopping_list_mail_presents(s2, actor, group_id)) by {
                assert forall|q_id: PresentId|
                    shopping_list_mail_presents(s, actor, group_id).contains(q_id)
                        == shopping_list_mail_presents(s2, actor, group_id).contains(q_id)
                by {
                    if s.presents.contains_key(q_id) {
                        if q_id != spoil_p_id {
                            assert(s.presents[q_id] == s2.presents[q_id]);
                        } else {
                            // By wf(s) and wf(s2), actor cannot claim a present they receive.
                            assert(s.presents[spoil_p_id].claimed_by != Some(actor));
                            assert(s2.presents[spoil_p_id].claimed_by != Some(actor));
                        }
                    }
                }
            }
        }
    }
}

/// Theorem 24 (Claimed Wish Edit / Delete Zero Mail Oracle):
/// Models best-effort mail dispatch on `edit_present` and `remove_present`
/// returning `(domain_result, mail_dispatch_outcome)` and proves:
/// 1. **Provider-Outcome Invariance**: For ANY state `s` and ANY two provider outcomes
///    `outcome_1, outcome_2` (`Sent`, `Skipped`, `Failed`), `domain_result` is 100%
///    identical (`edit_present_with_best_effort_mail(...).0` and
///    `remove_present_with_best_effort_mail(...).0` do not depend on `provider_outcome`).
/// 2. **Zero Buyer-Discovery Oracle (Claimed vs Unclaimed Non-Interference)**:
///    For any two well-formed states `s1` and `s2` differing ONLY in `claimed_by`/`purchased`
///    on `p_id` where `is_recipient(s1, s1.presents[p_id], actor)`, and ANY provider
///    outcomes `outcome_1, outcome_2` (e.g., `Failed` in `s1` when notifying buyer vs
///    `Skipped` in `s2` when unclaimed):
///    - `edit_present_with_best_effort_mail` returns the EXACT SAME success/error status
///      AND identical `project_present(..., q_id, actor)` across the ENTIRE system!
///    - `remove_present_with_best_effort_mail` succeeds in BOTH states and yields the
///      EXACT SAME resulting `SystemState`!
/// Proves email delivery failures can NEVER serve as a buyer-discovery oracle for recipients.
pub proof fn lemma_claimed_wish_edit_delete_zero_mail_oracle(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    actor: UserId,
    new_content: ContentId,
    new_price: Option<nat>,
    outcome_1: MailDispatchOutcome,
    outcome_2: MailDispatchOutcome,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], actor),
    ensures
        // 1. Provider-outcome invariance on the same state (Sent vs Skipped vs Failed)
        edit_present_with_best_effort_mail(s1, actor, p_id, new_content, new_price, outcome_1).0
            == edit_present_with_best_effort_mail(s1, actor, p_id, new_content, new_price, outcome_2).0,
        remove_present_with_best_effort_mail(s1, actor, p_id, outcome_1).0
            == remove_present_with_best_effort_mail(s1, actor, p_id, outcome_2).0,
        // 2. Zero buyer-discovery oracle across claimed vs unclaimed states for edit_present
        ({
            let r1 = edit_present_with_best_effort_mail(
                s1,
                actor,
                p_id,
                new_content,
                new_price,
                outcome_1,
            ).0;
            let r2 = edit_present_with_best_effort_mail(
                s2,
                actor,
                p_id,
                new_content,
                new_price,
                outcome_2,
            ).0;
            &&& r1.is_ok() == r2.is_ok()
            &&& (r1.is_err() ==> r1 == r2)
            &&& (r1.is_ok() ==> (forall|q_id: PresentId|
                project_present(r1.unwrap(), q_id, actor)
                    == project_present(r2.unwrap(), q_id, actor)))
        }),
        // 3. Zero buyer-discovery oracle across claimed vs unclaimed states for remove_present
        ({
            let d1 = remove_present_with_best_effort_mail(s1, actor, p_id, outcome_1).0;
            let d2 = remove_present_with_best_effort_mail(s2, actor, p_id, outcome_2).0;
            &&& d1.is_ok()
            &&& d2.is_ok()
            &&& d1.unwrap() == d2.unwrap()
        }),
{
    lemma_recipient_non_interference_generalized(
        s1,
        s2,
        p_id,
        actor,
        false,
        new_content,
        new_price,
    );
    let r1 = edit_present_with_best_effort_mail(
        s1,
        actor,
        p_id,
        new_content,
        new_price,
        outcome_1,
    ).0;
    let r2 = edit_present_with_best_effort_mail(
        s2,
        actor,
        p_id,
        new_content,
        new_price,
        outcome_2,
    ).0;
    if valid_price(new_price) {
        assert(r1.is_ok() && r2.is_ok());
        let st1 = r1.unwrap();
        let st2 = r2.unwrap();
        assert forall|q_id: PresentId|
            project_present(st1, q_id, actor) == project_present(st2, q_id, actor)
        by {
            if q_id != p_id && st1.presents.contains_key(q_id) {
                assert(s1.presents[q_id] == s2.presents[q_id]);
                assert(st1.presents[q_id] == st2.presents[q_id]);
            }
        }
    } else {
        assert(r1 == Err(ProtocolError::PriceExceedsMax));
        assert(r2 == Err(ProtocolError::PriceExceedsMax));
    }
}

// ============================================================================
// 8c. Formal Proofs of Group Admins & Per-Admin Hide/Unhide Bought Presents
//     (Theorems 25–29)
// ============================================================================

/// Theorem 25 (Admin Hierarchy, Creator Protection & Atomic Reveal Revocation):
/// In every well-formed state `s`:
/// 1. Every group's creator `g.created_by` is permanently an active admin and can
///    NEVER be demoted (`Err(Forbidden)` for admins, `.is_err()` for all actors).
/// 2. Non-members (`Err(NotGroupMember)`) and non-admin members (`Err(Forbidden)`)
///    can NEVER promote/demote admins or call `admin_add_member`.
/// 3. Demoting an admin atomically removes them from BOTH `admins` AND
///    `admin_reveal_own_claims`, preserves `wf(s_next)`, and immediately restores
///    strict Surprise-Shield blindness on `project_my_wishlist_item`.
pub proof fn lemma_admin_hierarchy_and_creator_protection(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    target: UserId,
    make_admin: bool,
)
    requires
        wf(s),
    ensures
        // 1. Creator is always an active admin and can never be demoted.
        s.groups.contains_key(group_id) ==> (
            is_group_admin(s.groups[group_id], s.groups[group_id].created_by)
                && set_member_admin(s, actor, group_id, s.groups[group_id].created_by, false).is_err()
        ),
        (s.groups.contains_key(group_id) && is_group_admin(s.groups[group_id], actor))
            ==> set_member_admin(s, actor, group_id, s.groups[group_id].created_by, false)
                == Err(ProtocolError::Forbidden),
        // 2. Non-members and non-admin members cannot promote/demote or add members.
        (s.groups.contains_key(group_id) && !s.groups[group_id].members.contains(actor)) ==> (
            set_member_admin(s, actor, group_id, target, make_admin)
                == Err(ProtocolError::NotGroupMember)
                && admin_add_member(s, actor, group_id, target)
                    == Err(ProtocolError::NotGroupMember)
        ),
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && !is_group_admin(s.groups[group_id], actor)) ==> (
            set_member_admin(s, actor, group_id, target, make_admin)
                == Err(ProtocolError::Forbidden)
                && admin_add_member(s, actor, group_id, target)
                    == Err(ProtocolError::Forbidden)
        ),
        // 3. Demoting an admin atomically clears both `admins` and `admin_reveal_own_claims`,
        //    preserves `wf`, and immediately restores blind `project_my_wishlist_item`.
        set_member_admin(s, actor, group_id, target, false).is_ok() ==> ({
            let s_next = set_member_admin(s, actor, group_id, target, false).unwrap();
            let g_next = s_next.groups[group_id];
            &&& wf(s_next)
            &&& !g_next.admins.contains(target)
            &&& !g_next.admin_reveal_own_claims.contains(target)
            &&& !is_group_admin(g_next, target)
            &&& !can_reveal_own_claims(g_next, target)
            &&& (forall|p_id: PresentId|
                #[trigger] s_next.presents.contains_key(p_id)
                    && s_next.presents[p_id].group_id == group_id
                    && is_recipient(s_next, s_next.presents[p_id], target)
                    ==> project_my_wishlist_item(s_next, target, p_id)
                        == Some(RecipientWishlistItemView {
                            present_id: p_id,
                            revealed_claimed_by: None,
                            revealed_purchased: None,
                        }))
        }),
{
    if set_member_admin(s, actor, group_id, target, false).is_ok() {
        lemma_set_member_admin_preserves_wf(s, actor, group_id, target, false);
    }
}

/// Theorem 26 (Non-Admin Never Reveals Own Claims & Full Non-Interference):
/// For ANY well-formed states `s1`, `s2` and ANY non-admin group member `u`:
/// 1. Calling `set_admin_reveal_own_claims` ALWAYS fails with `Err(Forbidden)`.
/// 2. `!can_reveal_own_claims(s1.groups[group_id], u)` ALWAYS holds (by `wf`).
/// 3. For every personal or subgroup wish `p_id` of `u` in `group_id`,
///    `project_my_wishlist_item(s1, u, p_id)` ALWAYS returns
///    `revealed_claimed_by == None && revealed_purchased == None`.
/// 4. Across any two states `s1, s2` differing only in claim/purchase status of `p_id`,
///    `project_my_wishlist_item` is 100% observationally identical for `u` across the
///    entire system (zero side-channel leakage).
pub proof fn lemma_non_admin_never_reveals_own_claims(
    s1: SystemState,
    s2: SystemState,
    group_id: GroupId,
    u: UserId,
    p_id: PresentId,
    reveal: bool,
)
    requires
        wf(s1),
        s1.groups.contains_key(group_id),
        s1.groups[group_id].members.contains(u),
        !is_group_admin(s1.groups[group_id], u),
    ensures
        set_admin_reveal_own_claims(s1, u, group_id, reveal) == Err(ProtocolError::Forbidden),
        !can_reveal_own_claims(s1.groups[group_id], u),
        !s1.groups[group_id].admin_reveal_own_claims.contains(u),
        (s1.presents.contains_key(p_id)
            && s1.presents[p_id].group_id == group_id
            && is_recipient(s1, s1.presents[p_id], u))
            ==> project_my_wishlist_item(s1, u, p_id)
                == Some(RecipientWishlistItemView {
                    present_id: p_id,
                    revealed_claimed_by: None,
                    revealed_purchased: None,
                }),
        (wf(s2)
            && states_differ_only_in_claim_status(s1, s2, p_id)
            && s1.presents[p_id].group_id == group_id)
            ==> (forall|q_id: PresentId|
                project_my_wishlist_item(s1, u, q_id) == project_my_wishlist_item(s2, u, q_id)),
{
    let g = s1.groups[group_id];
    assert(g.admin_reveal_own_claims.subset_of(g.admins));
    assert(!g.admins.contains(u));
    if wf(s2) && states_differ_only_in_claim_status(s1, s2, p_id)
        && s1.presents[p_id].group_id == group_id
    {
        assert forall|q_id: PresentId|
            project_my_wishlist_item(s1, u, q_id) == project_my_wishlist_item(s2, u, q_id)
        by {
            if s1.presents.contains_key(q_id) {
                if q_id != p_id {
                    assert(s1.presents[q_id] == s2.presents[q_id]);
                } else {
                    assert(s1.presents[p_id].group_id == s2.presents[p_id].group_id);
                    assert(s1.presents[p_id].target == s2.presents[p_id].target);
                    assert(is_recipient(s1, s1.presents[p_id], u)
                        == is_recipient(s2, s2.presents[p_id], u));
                    assert(!can_reveal_own_claims(s2.groups[group_id], u));
                }
            } else {
                assert(!s2.presents.contains_key(q_id));
            }
        }
    }
}

/// Theorem 27 (Hidden Admin Strict Surprise Shield & Default-Hidden Creation/Promotion):
/// 1. Newly created groups ALWAYS start with `!can_reveal_own_claims(g, creator)`.
/// 2. Newly promoted admins (`!old_g.admins.contains(target)`) ALWAYS start with
///    `!can_reveal_own_claims(new_g, target)` (hidden by default!).
/// 3. Immediately after an admin toggles `reveal = false`, `!can_reveal_own_claims(new_g, admin)`.
/// 4. For ANY admin with `!can_reveal_own_claims(g, admin)` — covering BOTH personal
///    `AccountUser(admin)` AND subgroup `Subgroup(sg)` wishes — `project_my_wishlist_item`
///    ALWAYS returns `revealed_claimed_by == None && revealed_purchased == None` and
///    satisfies full observational non-interference across `states_differ_only_in_claim_status`.
pub proof fn lemma_hidden_admin_strict_surprise_shield(
    s1: SystemState,
    s2: SystemState,
    actor: UserId,
    group_id: GroupId,
    admin: UserId,
    target: UserId,
    p_id: PresentId,
)
    requires
        wf(s1),
    ensures
        // 1. Newly created group starts hidden (Surprise Shield ON).
        create_group(s1, group_id, actor).is_ok() ==> (
            !can_reveal_own_claims(create_group(s1, group_id, actor).unwrap().groups[group_id], actor)
        ),
        // 2. Newly promoted admin starts hidden (Surprise Shield ON).
        (s1.groups.contains_key(group_id)
            && !s1.groups[group_id].admins.contains(target)
            && set_member_admin(s1, actor, group_id, target, true).is_ok()) ==> (
            !can_reveal_own_claims(
                set_member_admin(s1, actor, group_id, target, true).unwrap().groups[group_id],
                target,
            )
        ),
        // 3. Toggling reveal = false turns Surprise Shield back ON immediately.
        set_admin_reveal_own_claims(s1, admin, group_id, false).is_ok() ==> (
            !can_reveal_own_claims(
                set_admin_reveal_own_claims(s1, admin, group_id, false).unwrap().groups[group_id],
                admin,
            )
        ),
        // 4. Hidden admin strict blindness + full observational non-interference
        //    (covers both personal AccountUser AND Subgroup wishes via unified `is_recipient`).
        (s1.groups.contains_key(group_id)
            && is_group_admin(s1.groups[group_id], admin)
            && !can_reveal_own_claims(s1.groups[group_id], admin)
            && s1.presents.contains_key(p_id)
            && s1.presents[p_id].group_id == group_id
            && is_recipient(s1, s1.presents[p_id], admin)) ==> (
            project_my_wishlist_item(s1, admin, p_id)
                == Some(RecipientWishlistItemView {
                    present_id: p_id,
                    revealed_claimed_by: None,
                    revealed_purchased: None,
                })
        ),
        (s1.groups.contains_key(group_id)
            && is_group_admin(s1.groups[group_id], admin)
            && !can_reveal_own_claims(s1.groups[group_id], admin)
            && wf(s2)
            && states_differ_only_in_claim_status(s1, s2, p_id)
            && s1.presents[p_id].group_id == group_id) ==> (
            forall|q_id: PresentId|
                project_my_wishlist_item(s1, admin, q_id) == project_my_wishlist_item(s2, admin, q_id)
        ),
{
    if s1.groups.contains_key(group_id) && !s1.groups[group_id].admins.contains(target) {
        let g = s1.groups[group_id];
        assert(g.admin_reveal_own_claims.subset_of(g.admins));
        assert(!g.admin_reveal_own_claims.contains(target));
    }
    if s1.groups.contains_key(group_id)
        && is_group_admin(s1.groups[group_id], admin)
        && !can_reveal_own_claims(s1.groups[group_id], admin)
        && wf(s2)
        && states_differ_only_in_claim_status(s1, s2, p_id)
        && s1.presents[p_id].group_id == group_id
    {
        assert forall|q_id: PresentId|
            project_my_wishlist_item(s1, admin, q_id) == project_my_wishlist_item(s2, admin, q_id)
        by {
            if s1.presents.contains_key(q_id) {
                if q_id != p_id {
                    assert(s1.presents[q_id] == s2.presents[q_id]);
                } else {
                    assert(s1.presents[p_id].group_id == s2.presents[p_id].group_id);
                    assert(s1.presents[p_id].target == s2.presents[p_id].target);
                    assert(is_recipient(s1, s1.presents[p_id], admin)
                        == is_recipient(s2, s2.presents[p_id], admin));
                    assert(!can_reveal_own_claims(s2.groups[group_id], admin));
                }
            } else {
                assert(!s2.presents.contains_key(q_id));
            }
        }
    }
}

/// Theorem 28 (Unhidden Admin Isolation, Reversibility & Preserved Domain Invariants):
/// When active admin `admin_a` toggles `reveal = true` in `group1`:
/// 1. Does NOT change `can_reveal_own_claims` for any other user `other_user != admin_a`
///    in `group1`.
/// 2. Does NOT change `can_reveal_own_claims` for `admin_a` (or any user) in any other
///    group `group2 != group1`.
/// 3. Does NOT permit `admin_a` to self-claim any personal or subgroup wish (`claim_present`
///    still fails with `Err(SelfActionForbidden)`!).
/// 4. Does NOT weaken private budget isolation (`view_budget` returns `None` and
///    `set_total_budget` returns `Err(NotBudgetOwner)` for every `owner != admin_a`).
/// 5. Toggling `reveal = false` succeeds immediately, preserves `wf`, and restores
///    strict `project_my_wishlist_item` blindness (`None, None`) for all of `admin_a`'s
///    personal and subgroup wishes in `group1`.
pub proof fn lemma_unhidden_admin_isolation_reversibility_and_invariants(
    s: SystemState,
    admin_a: UserId,
    group1: GroupId,
)
    requires
        wf(s),
        s.groups.contains_key(group1),
        is_group_admin(s.groups[group1], admin_a),
    ensures
        set_admin_reveal_own_claims(s, admin_a, group1, true).is_ok(),
        ({
            let s_unhidden = set_admin_reveal_own_claims(s, admin_a, group1, true).unwrap();
            &&& wf(s_unhidden)
            &&& can_reveal_own_claims(s_unhidden.groups[group1], admin_a)
            // While unhidden, `project_my_wishlist_item` accurately exposes claim/purchase status.
            &&& (forall|p_id: PresentId|
                #[trigger] s_unhidden.presents.contains_key(p_id)
                    && s_unhidden.presents[p_id].group_id == group1
                    && is_recipient(s_unhidden, s_unhidden.presents[p_id], admin_a)
                    ==> project_my_wishlist_item(s_unhidden, admin_a, p_id)
                        == Some(RecipientWishlistItemView {
                            present_id: p_id,
                            revealed_claimed_by: s_unhidden.presents[p_id].claimed_by,
                            revealed_purchased: Some(s_unhidden.presents[p_id].purchased),
                        }))
            // 1. Per-user isolation within group1.
            &&& (forall|other_user: UserId|
                other_user != admin_a
                    ==> can_reveal_own_claims(s_unhidden.groups[group1], other_user)
                        == can_reveal_own_claims(s.groups[group1], other_user))
            // 2. Per-group isolation across every other group2 != group1.
            &&& (forall|group2: GroupId, u: UserId|
                group2 != group1 && s.groups.contains_key(group2) ==> (
                    s_unhidden.groups.contains_key(group2)
                        && s_unhidden.groups[group2] == s.groups[group2]
                        && can_reveal_own_claims(s_unhidden.groups[group2], u)
                            == can_reveal_own_claims(s.groups[group2], u)
                ))
            // 3. No self-claiming (even while unhidden, for personal AND subgroup wishes!).
            &&& (forall|p_id: PresentId|
                #[trigger] s_unhidden.presents.contains_key(p_id)
                    && is_recipient(s_unhidden, s_unhidden.presents[p_id], admin_a)
                    ==> claim_present(s_unhidden, admin_a, p_id)
                        == Err(ProtocolError::SelfActionForbidden))
            // 4. Private budget isolation stays 100% intact.
            &&& (forall|g_id: GroupId, owner: UserId|
                owner != admin_a ==> view_budget(s_unhidden, g_id, owner, admin_a).is_none())
            &&& (forall|g_id: GroupId, owner: UserId, total_budget: Option<nat>|
                owner != admin_a
                    && s_unhidden.groups.contains_key(g_id)
                    && s_unhidden.groups[g_id].members.contains(admin_a)
                    ==> set_total_budget(s_unhidden, admin_a, g_id, owner, total_budget)
                        == Err(ProtocolError::NotBudgetOwner))
            // 5. Instant reversibility: toggling reveal = false immediately restores blindness.
            &&& set_admin_reveal_own_claims(s_unhidden, admin_a, group1, false).is_ok()
            &&& ({
                let s_rehidden =
                    set_admin_reveal_own_claims(s_unhidden, admin_a, group1, false).unwrap();
                &&& wf(s_rehidden)
                &&& !can_reveal_own_claims(s_rehidden.groups[group1], admin_a)
                &&& (forall|p_id: PresentId|
                    #[trigger] s_rehidden.presents.contains_key(p_id)
                        && s_rehidden.presents[p_id].group_id == group1
                        && is_recipient(s_rehidden, s_rehidden.presents[p_id], admin_a)
                        ==> project_my_wishlist_item(s_rehidden, admin_a, p_id)
                            == Some(RecipientWishlistItemView {
                                present_id: p_id,
                                revealed_claimed_by: None,
                                revealed_purchased: None,
                            }))
            })
        }),
{
    lemma_set_admin_reveal_own_claims_preserves_wf(s, admin_a, group1, true);
    let s_unhidden = set_admin_reveal_own_claims(s, admin_a, group1, true).unwrap();
    lemma_set_admin_reveal_own_claims_preserves_wf(s_unhidden, admin_a, group1, false);
    assert forall|p_id: PresentId|
        #[trigger] s_unhidden.presents.contains_key(p_id)
            && is_recipient(s_unhidden, s_unhidden.presents[p_id], admin_a)
        implies claim_present(s_unhidden, admin_a, p_id) == Err(ProtocolError::SelfActionForbidden)
    by {
        lemma_recipient_is_group_member(s_unhidden, p_id, admin_a);
    }
}

/// Theorem 29 (Admin Wish Creation For Member Preserves `wf` and Recipient Blindness):
/// 1. Non-admin members calling `admin_add_present_for_member` fail with `Err(Forbidden)`
///    (and non-members fail with `Err(NotGroupMember)`).
/// 2. When an active admin adds a wish for member `target_user`, `wf(s1)` is preserved,
///    `target_user` is the recipient (`AccountUser(target_user)`), and the present starts
///    unclaimed & unpurchased.
/// 3. If `!can_reveal_own_claims(g, target_user)`, `project_my_wishlist_item` for
///    `target_user` remains strictly blind (`None, None`) immediately AND even after
///    another group member `buyer` claims and marks the wish purchased!
pub proof fn lemma_admin_add_wish_for_member_preserves_wf_and_blindness(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    target_user: UserId,
    buyer: UserId,
    content_id: ContentId,
    price_cents: Option<nat>,
)
    requires
        wf(s),
    ensures
        // 1. Authorization: non-members get NotGroupMember, non-admin members get Forbidden.
        (s.groups.contains_key(group_id) && !s.groups[group_id].members.contains(actor))
            ==> admin_add_present_for_member(
                s,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                price_cents,
            ) == Err(ProtocolError::NotGroupMember),
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && !is_group_admin(s.groups[group_id], actor))
            ==> admin_add_present_for_member(
                s,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                price_cents,
            ) == Err(ProtocolError::Forbidden),
        // 2 & 3. Admin creation preserves wf and target_user's blindness across claim & purchase.
        admin_add_present_for_member(
            s,
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        ).is_ok() ==> ({
            let s1 = admin_add_present_for_member(
                s,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                price_cents,
            ).unwrap();
            &&& wf(s1)
            &&& s1.presents.contains_key(present_id)
            &&& s1.presents[present_id].group_id == group_id
            &&& s1.presents[present_id].target == RecipientTarget::AccountUser(target_user)
            &&& is_recipient(s1, s1.presents[present_id], target_user)
            &&& s1.presents[present_id].claimed_by.is_none()
            &&& !s1.presents[present_id].purchased
            &&& (!can_reveal_own_claims(s.groups[group_id], target_user) ==> (
                project_my_wishlist_item(s1, target_user, present_id)
                    == Some(RecipientWishlistItemView {
                        present_id,
                        revealed_claimed_by: None,
                        revealed_purchased: None,
                    })
                    && (s.groups[group_id].members.contains(buyer) && buyer != target_user ==> ({
                        &&& claim_present(s1, buyer, present_id).is_ok()
                        &&& ({
                            let s2 = claim_present(s1, buyer, present_id).unwrap();
                            &&& wf(s2)
                            &&& mark_purchased(s2, buyer, present_id, true).is_ok()
                            &&& project_my_wishlist_item(s2, target_user, present_id)
                                == Some(RecipientWishlistItemView {
                                    present_id,
                                    revealed_claimed_by: None,
                                    revealed_purchased: None,
                                })
                            &&& ({
                                let s3 = mark_purchased(s2, buyer, present_id, true).unwrap();
                                &&& wf(s3)
                                &&& s3.presents[present_id].claimed_by == Some(buyer)
                                &&& s3.presents[present_id].purchased
                                &&& project_my_wishlist_item(s3, target_user, present_id)
                                    == Some(RecipientWishlistItemView {
                                        present_id,
                                        revealed_claimed_by: None,
                                        revealed_purchased: None,
                                    })
                                &&& project_present(s3, present_id, target_user).is_some()
                                &&& project_present(s3, present_id, target_user)
                                    .unwrap()
                                    .claimed_by
                                    .is_none()
                                &&& !project_present(s3, present_id, target_user).unwrap().purchased
                                // Active admin can also edit/remove the member's wish while
                                // preserving `wf`, claim/purchase state, and recipient blindness!
                                &&& can_manage_present(s3, s3.presents[present_id], actor)
                                &&& edit_present(s3, actor, present_id, content_id, price_cents).is_ok()
                                &&& ({
                                    let s4 = edit_present(
                                        s3,
                                        actor,
                                        present_id,
                                        content_id,
                                        price_cents,
                                    ).unwrap();
                                    &&& wf(s4)
                                    &&& s4.presents[present_id].claimed_by == Some(buyer)
                                    &&& s4.presents[present_id].purchased
                                    &&& project_my_wishlist_item(s4, target_user, present_id)
                                        == Some(RecipientWishlistItemView {
                                            present_id,
                                            revealed_claimed_by: None,
                                            revealed_purchased: None,
                                        })
                                })
                                &&& remove_present(s3, actor, present_id).is_ok()
                                &&& wf(remove_present(s3, actor, present_id).unwrap())
                            })
                        })
                    }))
            ))
        }),
{
    if admin_add_present_for_member(
        s,
        actor,
        present_id,
        group_id,
        target_user,
        content_id,
        price_cents,
    ).is_ok() {
        lemma_admin_add_present_for_member_preserves_wf(
            s,
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        );
        let s1 = admin_add_present_for_member(
            s,
            actor,
            present_id,
            group_id,
            target_user,
            content_id,
            price_cents,
        ).unwrap();
        if !can_reveal_own_claims(s.groups[group_id], target_user)
            && s.groups[group_id].members.contains(buyer)
            && buyer != target_user
        {
            assert(!is_recipient(s1, s1.presents[present_id], buyer));
            assert(claim_present(s1, buyer, present_id).is_ok());
            lemma_claim_present_preserves_wf(s1, buyer, present_id);
            let s2 = claim_present(s1, buyer, present_id).unwrap();
            assert(mark_purchased(s2, buyer, present_id, true).is_ok());
            lemma_mark_purchased_preserves_wf(s2, buyer, present_id, true);
            let s3 = mark_purchased(s2, buyer, present_id, true).unwrap();
            assert(can_manage_present(s3, s3.presents[present_id], actor));
            lemma_edit_present_preserves_wf(s3, actor, present_id, content_id, price_cents);
            lemma_remove_present_preserves_wf(s3, actor, present_id);
        }
    }
}

/// Theorem 29b (Admin Management of Member & Subgroup Wishes Preserves `wf` and Blindness):
/// Matches production `src/domain/rules.rs::can_manage_present`:
/// 1. Any active group admin `admin` in `p.group_id` satisfies `can_manage_present(s, p, admin)`
///    for BOTH `AccountUser(u)` wishes AND `Subgroup(sg)` wishes (even when `admin` is neither
///    the recipient nor `p.created_by`).
/// 2. `edit_present` by `admin` (with a valid price) succeeds, preserves `wf`, preserves
///    `claimed_by`/`purchased`, and preserves strict Surprise-Shield blindness on BOTH
///    `project_my_wishlist_item` and `project_present` for every hidden/non-admin recipient `r`.
/// 3. `remove_present` by `admin` succeeds, removes `p_id`, and preserves `wf`.
/// 4. Non-admin members who are neither recipient nor subgroup creator are rejected with
///    `Err(ProtocolError::NotRecipient)` on both `edit_present` and `remove_present`.
pub proof fn lemma_admin_manage_member_and_subgroup_wishes_preserves_wf_and_blindness(
    s: SystemState,
    admin: UserId,
    non_admin: UserId,
    p_id: PresentId,
    new_content_id: ContentId,
    new_price_cents: Option<nat>,
)
    requires
        wf(s),
        s.presents.contains_key(p_id),
        is_group_admin(s.groups[s.presents[p_id].group_id], admin),
        valid_price(new_price_cents),
    ensures
        can_manage_present(s, s.presents[p_id], admin),
        edit_present(s, admin, p_id, new_content_id, new_price_cents).is_ok(),
        ({
            let p = s.presents[p_id];
            let s_edited = edit_present(s, admin, p_id, new_content_id, new_price_cents).unwrap();
            &&& wf(s_edited)
            &&& s_edited.presents[p_id].content_id == new_content_id
            &&& s_edited.presents[p_id].price_cents == new_price_cents
            &&& s_edited.presents[p_id].claimed_by == p.claimed_by
            &&& s_edited.presents[p_id].purchased == p.purchased
            &&& (forall|r: UserId|
                is_recipient(s, p, r) && !can_reveal_own_claims(s.groups[p.group_id], r) ==> (
                    project_my_wishlist_item(s_edited, r, p_id)
                        == Some(RecipientWishlistItemView {
                            present_id: p_id,
                            revealed_claimed_by: None,
                            revealed_purchased: None,
                        })
                        && project_present(s_edited, p_id, r).is_some()
                        && project_present(s_edited, p_id, r).unwrap().claimed_by.is_none()
                        && !project_present(s_edited, p_id, r).unwrap().purchased
                ))
        }),
        remove_present(s, admin, p_id).is_ok(),
        !remove_present(s, admin, p_id).unwrap().presents.contains_key(p_id),
        wf(remove_present(s, admin, p_id).unwrap()),
        // Non-admin non-recipient (and non-creator for subgroups) is strictly rejected!
        ({
            let p = s.presents[p_id];
            let g = s.groups[p.group_id];
            (g.members.contains(non_admin)
                && !is_group_admin(g, non_admin)
                && !is_recipient(s, p, non_admin)
                && match p.target {
                    RecipientTarget::AccountUser(_) => true,
                    RecipientTarget::Subgroup(_) => non_admin != p.created_by,
                    RecipientTarget::ManagedPerson(_) => false,
                }) ==> (
                !can_manage_present(s, p, non_admin)
                    && edit_present(s, non_admin, p_id, new_content_id, new_price_cents)
                        == Err(ProtocolError::NotRecipient)
                    && remove_present(s, non_admin, p_id) == Err(ProtocolError::NotRecipient)
            )
        }),
{
    let p = s.presents[p_id];
    lemma_edit_present_preserves_wf(s, admin, p_id, new_content_id, new_price_cents);
    lemma_remove_present_preserves_wf(s, admin, p_id);
    let s_edited = edit_present(s, admin, p_id, new_content_id, new_price_cents).unwrap();
    assert forall|r: UserId|
        is_recipient(s, p, r) && !can_reveal_own_claims(s.groups[p.group_id], r)
        implies (
            project_my_wishlist_item(s_edited, r, p_id)
                == Some(RecipientWishlistItemView {
                    present_id: p_id,
                    revealed_claimed_by: None,
                    revealed_purchased: None,
                })
                && project_present(s_edited, p_id, r).is_some()
                && project_present(s_edited, p_id, r).unwrap().claimed_by.is_none()
                && !project_present(s_edited, p_id, r).unwrap().purchased
        )
    by {
        lemma_recipient_is_group_member(s, p_id, r);
        assert(is_recipient(s_edited, s_edited.presents[p_id], r));
    }
}

// ============================================================================
// 8d. Formal Proofs of Multi-Country Compliance: Consent/GPC, COPPA/GDPR Art. 8,
//     GDPR Art. 15/20 DSAR Export, & GDPR Art. 17 Right to Erasure (Theorems 30–37)
// ============================================================================

/// Theorem 30 (Consent Default-Deny & 180-Day TTL Enforcement — ePrivacy / GDPR Art. 7):
/// 1. `default_consent()` denies `preferences` and `external_media` while preserving `necessary == true`.
/// 2. Whenever a user has NO consent record OR their consent record has expired
///    (`now >= rec.expires_at`), `effective_consent(s, user, now)` ALWAYS denies non-essential
///    categories (`preferences == false`, `external_media == false`) while preserving `necessary == true`.
/// 3. `record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now)` records
///    consent with a 180-day TTL (`expires_at == now + CONSENT_TTL_SECONDS`), preserves `wf(s_next)`,
///    honors the record strictly before expiry (`t_active < expires_at`), and unconditionally
///    falls back to default-deny at or after expiry (`t_expired >= expires_at`).
pub proof fn lemma_consent_default_deny_and_ttl_enforcement(
    s: SystemState,
    user: UserId,
    actor: UserId,
    req_preferences: bool,
    req_external_media: bool,
    gpc_signal: bool,
    now: nat,
    t_active: nat,
    t_expired: nat,
)
    requires
        wf(s),
    ensures
        // 1. Default consent strictly denies optional categories while allowing necessary
        default_consent().necessary == true,
        !default_consent().preferences,
        !default_consent().external_media,
        // 2. Absent consent -> default-deny
        !s.consents.contains_key(user) ==> (
            effective_consent(s, user, now) == default_consent()
                && effective_consent(s, user, now).necessary == true
                && !consent_allows_preferences(s, user, now)
                && !consent_allows_external_media(s, user, now)
        ),
        // 3. Expired consent (now >= expires_at) -> default-deny
        (s.consents.contains_key(user) && now >= s.consents[user].expires_at) ==> (
            effective_consent(s, user, now) == default_consent()
                && effective_consent(s, user, now).necessary == true
                && !consent_allows_preferences(s, user, now)
                && !consent_allows_external_media(s, user, now)
        ),
        // 4. Setting consent with 180-day TTL succeeds, preserves wf, and enforces TTL boundary
        record_consent(s, actor, req_preferences, req_external_media, gpc_signal, now).is_ok(),
        ({
            let s_next = record_consent(
                s,
                actor,
                req_preferences,
                req_external_media,
                gpc_signal,
                now,
            ).unwrap();
            let rec = s_next.consents[actor];
            &&& wf(s_next)
            &&& s_next.consents.contains_key(actor)
            &&& rec.necessary == true
            &&& rec.expires_at == now + (CONSENT_TTL_SECONDS as nat)
            &&& (t_active < rec.expires_at ==> effective_consent(s_next, actor, t_active) == rec)
            &&& (t_expired >= rec.expires_at ==> (
                effective_consent(s_next, actor, t_expired) == default_consent()
                    && effective_consent(s_next, actor, t_expired).necessary == true
                    && !consent_allows_preferences(s_next, actor, t_expired)
                    && !consent_allows_external_media(s_next, actor, t_expired)
            ))
        }),
{
    lemma_record_consent_preserves_wf(
        s,
        actor,
        req_preferences,
        req_external_media,
        gpc_signal,
        now,
    );
}

/// Theorem 31 (Global Privacy Control Unconditional Suppression — CCPA / CPRA / Sec-GPC: 1):
/// Whenever `gpc_signal == true`, `record_consent` unconditionally forces:
/// - `preferences == false`
/// - `external_media == false`
/// - `gpc_applied == true`
/// - `necessary == true`
/// regardless of requested `(req_preferences, req_external_media)` (even `(true, true)`!),
/// so for ANY timestamp `t`, both `consent_allows_preferences` and `consent_allows_external_media`
/// are `false`, `wf(s_next)` holds, and all other users' consents are untouched.
pub proof fn lemma_gpc_signal_suppresses_non_essential_consent(
    s: SystemState,
    actor: UserId,
    req_preferences: bool,
    req_external_media: bool,
    now: nat,
    t: nat,
    other: UserId,
)
    requires
        wf(s),
        other != actor,
    ensures
        record_consent(s, actor, req_preferences, req_external_media, true, now).is_ok(),
        ({
            let s_next = record_consent(
                s,
                actor,
                req_preferences,
                req_external_media,
                true,
                now,
            ).unwrap();
            let c = s_next.consents[actor];
            &&& wf(s_next)
            &&& wf_consents(s_next)
            &&& s_next.consents.contains_key(actor)
            &&& c.necessary == true
            &&& c.preferences == false
            &&& c.external_media == false
            &&& c.gpc_applied == true
            &&& c.expires_at == now + (CONSENT_TTL_SECONDS as nat)
            &&& effective_consent(s_next, actor, t).necessary == true
            &&& !consent_allows_preferences(s_next, actor, t)
            &&& !consent_allows_external_media(s_next, actor, t)
            &&& (s_next.consents.contains_key(other) == s.consents.contains_key(other))
            &&& (s.consents.contains_key(other) ==> s_next.consents[other] == s.consents[other])
        }),
{
    lemma_record_consent_preserves_wf(s, actor, req_preferences, req_external_media, true, now);
}

/// Theorem 32 (COPPA / GDPR Art. 8 Minor Data Minimization):
/// 1. In ANY well-formed state `s`, NO minor managed person ever has an email stored AND
///    every minor has attested parental consent (`mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested)`).
/// 2. Adding a minor (`is_minor == true`) via `create_managed_person` fails with
///    `Err(ProtocolError::MinorPolicyViolation)` unless `parental_consent_attested == true && !has_email`.
/// 3. Updating a minor (`is_minor == true`) via `update_managed_person` fails with
///    `Err(ProtocolError::MinorPolicyViolation)` unless `parental_consent_attested == true && !has_email`.
/// 4. The minor data-minimization invariant is preserved by every valid `step` and holds across
///    ANY arbitrary finite trace `run_trace(init_state(), actions)`.
pub proof fn lemma_coppa_minor_data_minimization(
    s: SystemState,
    action: Action,
    actions: Seq<Action>,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
)
    requires
        wf(s),
    ensures
        // 1. Current wf state: NO minor ever has an email stored, and all have parental attestation
        forall|id: ManagedPersonId|
            #[trigger] s.managed_persons.contains_key(id) && s.managed_persons[id].is_minor
                ==> (!s.managed_persons[id].has_email
                    && s.managed_persons[id].parental_consent_attested),
        // 2. Single-step transition preservation
        step(s, action).is_ok() ==> (
            forall|id: ManagedPersonId|
                #[trigger] step(s, action).unwrap().managed_persons.contains_key(id)
                    && step(s, action).unwrap().managed_persons[id].is_minor
                    ==> (!step(s, action).unwrap().managed_persons[id].has_email
                        && step(s, action).unwrap().managed_persons[id].parental_consent_attested)
        ),
        // 3. Arbitrary trace guarantee from init_state()
        forall|id: ManagedPersonId|
            #[trigger] run_trace(init_state(), actions).managed_persons.contains_key(id)
                && run_trace(init_state(), actions).managed_persons[id].is_minor
                ==> (!run_trace(init_state(), actions).managed_persons[id].has_email
                    && run_trace(init_state(), actions).managed_persons[id].parental_consent_attested),
        // 4. create_managed_person rejects invalid minor input
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && !s.managed_persons.contains_key(mp_id)
            && is_minor
            && (has_email || !parental_consent_attested))
            ==> create_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ) == Err(ProtocolError::MinorPolicyViolation),
        // 5. update_managed_person rejects invalid minor input
        (s.managed_persons.contains_key(mp_id)
            && s.groups.contains_key(s.managed_persons[mp_id].group_id)
            && s.groups[s.managed_persons[mp_id].group_id].members.contains(actor)
            && is_minor
            && (has_email || !parental_consent_attested))
            ==> update_managed_person(
                s,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ) == Err(ProtocolError::MinorPolicyViolation),
{
    if step(s, action).is_ok() {
        lemma_step_preserves_wf(s, action);
    }
    lemma_trace_preserves_wf(actions);
}

/// Theorem 33 (GDPR Art. 15(4) DSAR Export Surprise-Shield Non-Interference — Even For Unhidden Admins!):
/// For ANY two well-formed states `s1` and `s2` differing ONLY in `claimed_by`/`purchased` on
/// ANY present `p_id` where `is_recipient(s1, s1.presents[p_id], actor)` (covering BOTH personal
/// `AccountUser(actor)` wishes AND shared `Subgroup(sg)` wishes — EVEN IF `actor` is a group admin
/// with `admin_reveal_own_claims` enabled!):
/// 1. Every wish in `export_user_data(s1, actor).my_wishes` has `claimed_by.is_none() && !purchased`.
/// 2. `p_id` is exported in `my_wishes` with `claimed_by == None` and `purchased == false`.
/// 3. `export_user_data(s1, actor) == export_user_data(s2, actor)` (complete observational
///    non-interference, unconditionally protecting third-party buyer privacy under GDPR Art. 15(4)).
pub proof fn lemma_dsar_export_gdpr_art15_4_surprise_shield_non_interference(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    actor: UserId,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], actor),
    ensures
        // 1. Every wish in my_wishes (personal AND subgroup) is unconditionally blinded
        forall|q_id: PresentId|
            #[trigger] export_user_data(s1, actor).my_wishes.contains_key(q_id) ==> {
                let v = export_user_data(s1, actor).my_wishes[q_id];
                v.claimed_by.is_none() && !v.purchased
            },
        // 2. p_id itself is exported in my_wishes and blinded (even if actor has admin_reveal_own_claims!)
        export_user_data(s1, actor).my_wishes.contains_key(p_id),
        export_user_data(s1, actor).my_wishes[p_id].claimed_by.is_none(),
        !export_user_data(s1, actor).my_wishes[p_id].purchased,
        // 3. Full observational non-interference across the ENTIRE portable DSAR export
        export_user_data(s1, actor) == export_user_data(s2, actor),
{
    reveal(export_user_data);
    lemma_recipient_is_group_member(s1, p_id, actor);
    assert(is_recipient(s2, s2.presents[p_id], actor));
    lemma_recipient_is_group_member(s2, p_id, actor);

    let e1 = export_user_data(s1, actor);
    let e2 = export_user_data(s2, actor);

    assert(e1.owner == e2.owner);
    assert(e1.consent == e2.consent);
    assert(e1.mail_prefs == e2.mail_prefs);
    assert(e1.group_memberships =~= e2.group_memberships);
    assert(e1.private_budgets =~= e2.private_budgets);

    // By wf, a recipient of p_id can never hold a claim on p_id in either s1 or s2.
    assert(s1.presents[p_id].claimed_by != Some(actor)) by {
        if s1.presents[p_id].claimed_by == Some(actor) {
            assert(!is_recipient(s1, s1.presents[p_id], actor));
        }
    }
    assert(s2.presents[p_id].claimed_by != Some(actor)) by {
        if s2.presents[p_id].claimed_by == Some(actor) {
            assert(!is_recipient(s2, s2.presents[p_id], actor));
        }
    }
    assert(e1.own_claims =~= e2.own_claims) by {
        assert forall|q_id: PresentId|
            e1.own_claims.contains_key(q_id) == e2.own_claims.contains_key(q_id)
        by {
            if q_id != p_id && s1.presents.contains_key(q_id) {
                assert(s1.presents[q_id] == s2.presents[q_id]);
            }
        }
        assert forall|q_id: PresentId| e1.own_claims.contains_key(q_id) implies
            e1.own_claims[q_id] == e2.own_claims[q_id]
        by {
            assert(q_id != p_id);
            assert(s1.presents[q_id] == s2.presents[q_id]);
        }
    }

    assert(e1.my_wishes =~= e2.my_wishes) by {
        assert forall|q_id: PresentId|
            e1.my_wishes.contains_key(q_id) == e2.my_wishes.contains_key(q_id)
        by {
            if q_id != p_id && s1.presents.contains_key(q_id) {
                assert(s1.presents[q_id] == s2.presents[q_id]);
            }
        }
        assert forall|q_id: PresentId| e1.my_wishes.contains_key(q_id) implies
            e1.my_wishes[q_id] == e2.my_wishes[q_id]
        by {
            if q_id != p_id {
                assert(s1.presents[q_id] == s2.presents[q_id]);
            }
        }
    }
    assert(e1 == e2);
}

/// Theorem 34 (GDPR Art. 15 / 20 DSAR Export Strict Owner Isolation):
/// `export_user_data(s, actor)` NEVER includes or depends on another user `other != actor`'s
/// private budgets, consent record, mail preferences, or claims:
/// 1. Every exported budget has `owner == actor`; mutating `other`'s budget leaves export unchanged.
/// 2. Every exported claim has `claimed_by == Some(actor)`; presents claimed by `other` are excluded.
/// 3. `view_consent(s, other, actor)` is always `None`; mutating `other`'s consent leaves export unchanged.
/// 4. Mutating `other`'s `mail_prefs` leaves export unchanged.
/// 5. Every exported group membership is a group to which `actor` belongs.
pub proof fn lemma_dsar_export_strict_owner_isolation(
    s: SystemState,
    actor: UserId,
    other: UserId,
    other_group: GroupId,
    other_budget: BudgetPlan,
    other_consent: ConsentRecord,
    other_mail_prefs: MailPreferences,
)
    requires
        wf(s),
        other != actor,
    ensures
        ({
            let e = export_user_data(s, actor);
            &&& e.owner == actor
            &&& e.consent == view_consent(s, actor, actor)
            &&& view_consent(s, other, actor).is_none()
            &&& e.mail_prefs == user_mail_prefs(s, actor)
            &&& (forall|g_id: GroupId|
                #[trigger] e.group_memberships.contains_key(g_id)
                    ==> s.groups.contains_key(g_id) && s.groups[g_id].members.contains(actor))
            &&& (forall|g_id: GroupId|
                #[trigger] e.private_budgets.contains_key(g_id)
                    ==> e.private_budgets[g_id].owner == actor
                        && s.budgets.contains_key((g_id, actor))
                        && e.private_budgets[g_id] == s.budgets[(g_id, actor)])
            &&& (forall|p_id: PresentId|
                #[trigger] e.own_claims.contains_key(p_id)
                    ==> s.presents.contains_key(p_id)
                        && s.presents[p_id].claimed_by == Some(actor)
                        && e.own_claims[p_id].claimed_by == Some(actor))
            &&& (forall|p_id: PresentId|
                #[trigger] s.presents.contains_key(p_id)
                    && s.presents[p_id].claimed_by == Some(other)
                    ==> !e.own_claims.contains_key(p_id))
        }),
        // Non-interference wrt other's consent, mail_prefs, and private budgets
        export_user_data(
            SystemState { consents: s.consents.insert(other, other_consent), ..s },
            actor,
        ) == export_user_data(s, actor),
        export_user_data(
            SystemState { mail_prefs: s.mail_prefs.insert(other, other_mail_prefs), ..s },
            actor,
        ) == export_user_data(s, actor),
        export_user_data(
            SystemState { budgets: s.budgets.insert((other_group, other), other_budget), ..s },
            actor,
        ) == export_user_data(s, actor),
{
    reveal(export_user_data);
    let e = export_user_data(s, actor);
    assert forall|p_id: PresentId| #[trigger] e.own_claims.contains_key(p_id) implies
        s.presents.contains_key(p_id)
            && s.presents[p_id].claimed_by == Some(actor)
            && e.own_claims[p_id].claimed_by == Some(actor)
    by {
        let p = s.presents[p_id];
        assert(p.claimed_by == Some(actor));
        assert(!is_recipient(s, p, actor));
    }

    let s_c = SystemState { consents: s.consents.insert(other, other_consent), ..s };
    assert(export_user_data(s_c, actor).group_memberships =~= e.group_memberships);
    assert(export_user_data(s_c, actor).private_budgets =~= e.private_budgets);
    assert(export_user_data(s_c, actor).own_claims =~= e.own_claims);
    assert(export_user_data(s_c, actor).my_wishes =~= e.my_wishes);
    assert(export_user_data(s_c, actor) == e);

    let s_m = SystemState { mail_prefs: s.mail_prefs.insert(other, other_mail_prefs), ..s };
    assert(export_user_data(s_m, actor).group_memberships =~= e.group_memberships);
    assert(export_user_data(s_m, actor).private_budgets =~= e.private_budgets);
    assert(export_user_data(s_m, actor).own_claims =~= e.own_claims);
    assert(export_user_data(s_m, actor).my_wishes =~= e.my_wishes);
    assert(export_user_data(s_m, actor) == e);

    let s_b = SystemState { budgets: s.budgets.insert((other_group, other), other_budget), ..s };
    assert(export_user_data(s_b, actor).group_memberships =~= e.group_memberships);
    assert(export_user_data(s_b, actor).private_budgets =~= e.private_budgets) by {
        assert forall|g_id: GroupId|
            view_budget(s_b, g_id, actor, actor) == view_budget(s, g_id, actor, actor)
        by {
            assert((g_id, actor) != (other_group, other));
        }
    }
    assert(export_user_data(s_b, actor).own_claims =~= e.own_claims);
    assert(export_user_data(s_b, actor).my_wishes =~= e.my_wishes);
    assert(export_user_data(s_b, actor) == e);
}

/// Helper lemma: for any surviving group `g` in a `wf` state, `erased_group_new_creator(g, actor)`
/// is ALWAYS a remaining member (`!= actor`), prefers remaining admins when transferring from
/// `g.created_by == actor`, and keeps `g.created_by` unchanged otherwise.
pub proof fn lemma_erased_group_new_creator_valid(g: Group, actor: UserId)
    requires
        g.members.contains(g.created_by),
        g.admins.contains(g.created_by),
        g.admins.subset_of(g.members),
        !g.members.remove(actor).is_empty(),
    ensures
        ({
            let nc = erased_group_new_creator(g, actor);
            &&& g.members.remove(actor).contains(nc)
            &&& nc != actor
            &&& (g.created_by != actor ==> nc == g.created_by && g.admins.remove(actor).contains(nc))
            &&& (g.created_by == actor && !g.admins.remove(actor).is_empty()
                ==> g.admins.remove(actor).contains(nc))
        }),
{
    reveal(erased_group_new_creator);
    if g.created_by != actor {
        assert(g.members.remove(actor).contains(g.created_by));
        assert(g.admins.remove(actor).contains(g.created_by));
    } else if !g.admins.remove(actor).is_empty() {
        lemma_min_user_spec(g.admins.remove(actor));
        let nc = min_user(g.admins.remove(actor));
        assert(g.admins.remove(actor).contains(nc));
        assert(g.admins.contains(nc));
        assert(g.members.contains(nc));
        assert(nc != actor);
    } else {
        lemma_min_user_spec(g.members.remove(actor));
        let nc = min_user(g.members.remove(actor));
        assert(g.members.remove(actor).contains(nc));
        assert(nc != actor);
    }
}

/// Theorem 35 (GDPR Art. 17 Complete Account Erasure Preserves `wf` & Leaves Zero Residuals):
/// Proves `erase_user_account(s, actor)` for ANY well-formed state `s`:
/// 1. Preserves global `wf(s_next)` (including `g.admins.contains(g.created_by)`,
///    `g.admins.subset_of(g.members)`, `g.admin_reveal_own_claims.subset_of(g.admins)`,
///    COPPA minor invariants, subgroup partition, present invariants, budget invariants,
///    and consent invariants).
/// 2. Leaves ZERO memberships, ZERO admin roles, ZERO reveal flags, ZERO subgroup memberships,
///    ZERO active claims, ZERO `AccountUser(actor)` wishes, ZERO budgets, ZERO `mail_prefs`,
///    ZERO consents, and ZERO dangling `created_by` references to `actor` anywhere in `s_next`.
/// 3. Releases all surviving claims held by `actor` with `claimed_by == None && !purchased`.
/// 4. Deletes solo groups (with zero orphaned subgroups/managed_persons/presents/budgets) and
///    transfers `created_by` on surviving creator groups to a remaining admin (or remaining member
///    promoted to admin).
pub proof fn lemma_gdpr_art17_erasure_preserves_wf_and_leaves_zero_residuals(
    s: SystemState,
    actor: UserId,
)
    requires
        wf(s),
    ensures
        ({
            let s_next = erase_user_account(s, actor);
            &&& wf(s_next)
            // Zero group memberships, admin roles, reveal flags, or creator references
            &&& (forall|g_id: GroupId|
                #[trigger] s_next.groups.contains_key(g_id) ==> {
                    let g = s_next.groups[g_id];
                    &&& !g.members.contains(actor)
                    &&& !g.admins.contains(actor)
                    &&& !g.admin_reveal_own_claims.contains(actor)
                    &&& g.created_by != actor
                    &&& g.admins.contains(g.created_by)
                    &&& g.admins.subset_of(g.members)
                    &&& g.admin_reveal_own_claims.subset_of(g.admins)
                })
            // Zero subgroup memberships
            &&& (forall|sg_id: SubgroupId|
                #[trigger] s_next.subgroups.contains_key(sg_id)
                    ==> !s_next.subgroups[sg_id].account_members.contains(actor))
            // Zero AccountUser(actor) wishes, zero active claims, zero created_by == actor
            &&& (forall|p_id: PresentId|
                #[trigger] s_next.presents.contains_key(p_id) ==> {
                    let p = s_next.presents[p_id];
                    &&& p.target != RecipientTarget::AccountUser(actor)
                    &&& p.claimed_by != Some(actor)
                    &&& p.created_by != actor
                })
            // Released claims reset both claimed_by and purchased
            &&& (forall|p_id: PresentId|
                #[trigger] s_next.presents.contains_key(p_id)
                    && s.presents[p_id].claimed_by == Some(actor)
                    ==> s_next.presents[p_id].claimed_by.is_none()
                        && !s_next.presents[p_id].purchased)
            // Zero created_by == actor on managed persons
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] s_next.managed_persons.contains_key(mp_id)
                    ==> s_next.managed_persons[mp_id].created_by != actor)
            // Zero budgets owned by actor
            &&& (forall|key: (GroupId, UserId)|
                #[trigger] s_next.budgets.contains_key(key)
                    ==> key.1 != actor && s_next.budgets[key].owner != actor)
            // Zero mail_prefs and zero consents for actor
            &&& !s_next.mail_prefs.contains_key(actor)
            &&& !s_next.consents.contains_key(actor)
            // Solo groups completely deleted with zero orphans
            &&& (forall|g_id: GroupId|
                #[trigger] s.groups.contains_key(g_id)
                    && s.groups[g_id].members.remove(actor).is_empty() ==> {
                    &&& !s_next.groups.contains_key(g_id)
                    &&& (forall|mp_id: ManagedPersonId|
                        #[trigger] s_next.managed_persons.contains_key(mp_id)
                            ==> s_next.managed_persons[mp_id].group_id != g_id)
                    &&& (forall|sg_id: SubgroupId|
                        #[trigger] s_next.subgroups.contains_key(sg_id)
                            ==> s_next.subgroups[sg_id].group_id != g_id)
                    &&& (forall|p_id: PresentId|
                        #[trigger] s_next.presents.contains_key(p_id)
                            ==> s_next.presents[p_id].group_id != g_id)
                    &&& (forall|key: (GroupId, UserId)|
                        #[trigger] s_next.budgets.contains_key(key)
                            ==> key.0 != g_id)
                })
            // Creator transfer to remaining admin (or remaining member promoted to admin)
            &&& (forall|g_id: GroupId|
                #[trigger] s_next.groups.contains_key(g_id)
                    && s.groups[g_id].created_by == actor ==> {
                    let old_g = s.groups[g_id];
                    let new_g = s_next.groups[g_id];
                    &&& (!old_g.admins.remove(actor).is_empty()
                        ==> old_g.admins.remove(actor).contains(new_g.created_by))
                    &&& (old_g.admins.remove(actor).is_empty()
                        ==> old_g.members.remove(actor).contains(new_g.created_by)
                            && new_g.admins.contains(new_g.created_by))
                })
        }),
{
    reveal(wf_consents_map);
    reveal(erase_user_account);
    reveal(surviving_groups_after_erasure);
    reveal(erased_group_new_creator);
    let s_next = erase_user_account(s, actor);
    let surviving = surviving_groups_after_erasure(s, actor);

    assert(wf_groups(s_next)) by {
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
            let g = s_next.groups[g_id];
            &&& g.id == g_id
            &&& g.members.contains(g.created_by)
            &&& g.admins.contains(g.created_by)
            &&& g.admins.subset_of(g.members)
            &&& g.admin_reveal_own_claims.subset_of(g.admins)
        } by {
            assert(s.groups.contains_key(g_id));
            let old_g = s.groups[g_id];
            assert(!old_g.members.remove(actor).is_empty());
            if !old_g.members.contains(actor) {
                assert(s_next.groups[g_id] == old_g);
            } else {
                lemma_erased_group_new_creator_valid(old_g, actor);
                let nc = erased_group_new_creator(old_g, actor);
                let new_g = s_next.groups[g_id];
                assert(new_g.members.contains(nc));
                assert(new_g.admins.contains(nc));
                assert(new_g.admins.subset_of(new_g.members)) by {
                    assert forall|u: UserId| #[trigger] new_g.admins.contains(u) implies
                        new_g.members.contains(u)
                    by {
                        if u != nc {
                            assert(old_g.admins.contains(u));
                            assert(old_g.members.contains(u));
                        }
                    }
                }
                assert(new_g.admin_reveal_own_claims.subset_of(new_g.admins)) by {
                    assert forall|u: UserId|
                        #[trigger] new_g.admin_reveal_own_claims.contains(u) implies
                        new_g.admins.contains(u)
                    by {
                        assert(old_g.admin_reveal_own_claims.contains(u));
                        assert(old_g.admins.contains(u));
                        assert(u != actor);
                    }
                }
            }
        }
    }

    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId|
            #[trigger] s_next.managed_persons.contains_key(mp_id)
        implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
            &&& (mp.is_minor ==> (!mp.has_email && mp.parental_consent_attested))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let old_mp = s.managed_persons[mp_id];
            let old_g = s.groups[old_mp.group_id];
            assert(surviving.contains(old_mp.group_id));
            assert(!old_g.members.remove(actor).is_empty());
            if old_mp.created_by == actor {
                lemma_erased_group_new_creator_valid(old_g, actor);
                assert(old_g.members.contains(actor));
                assert(s_next.groups[old_mp.group_id].members.contains(
                    erased_group_new_creator(old_g, actor),
                ));
            } else {
                assert(old_g.members.contains(old_mp.created_by));
                assert(old_g.members.remove(actor).contains(old_mp.created_by));
                assert(s_next.groups[old_mp.group_id].members.contains(old_mp.created_by));
            }
        }
    }

    assert(wf_subgroups(s_next)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_next.subgroups.contains_key(sg_id) implies {
            let sg = s_next.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_next.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_next.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let old_sg = s.subgroups[sg_id];
            let new_sg = s_next.subgroups[sg_id];
            assert(surviving.contains(old_sg.group_id));
            assert forall|u: UserId| #[trigger] new_sg.account_members.contains(u) implies
                s_next.groups[new_sg.group_id].members.contains(u)
            by {
                assert(old_sg.account_members.contains(u));
                assert(u != actor);
                assert(s.groups[old_sg.group_id].members.contains(u));
                assert(s_next.groups[old_sg.group_id].members.contains(u));
            }
            assert forall|mp_id: ManagedPersonId|
                #[trigger] new_sg.managed_members.contains(mp_id)
            implies
                s_next.managed_persons.contains_key(mp_id)
                    && s_next.managed_persons[mp_id].group_id == new_sg.group_id
            by {
                assert(old_sg.managed_members.contains(mp_id));
                assert(s.managed_persons.contains_key(mp_id));
                assert(s.managed_persons[mp_id].group_id == old_sg.group_id);
            }
        }
    }

    assert(wf_subgroup_partition(s_next)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && s_next.subgroups[sg1].group_id == s_next.subgroups[sg2].group_id
                && #[trigger] s_next.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_next.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
            s_next.subgroups.contains_key(sg1)
                && s_next.subgroups.contains_key(sg2)
                && #[trigger] s_next.subgroups[sg1].managed_members.contains(mp_id)
                && #[trigger] s_next.subgroups[sg2].managed_members.contains(mp_id)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1].managed_members.contains(mp_id));
            assert(s.subgroups[sg2].managed_members.contains(mp_id));
        }
    }

    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u)
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_next, p, buyer)
                        && s_next.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let old_p = s.presents[p_id];
            let new_p = s_next.presents[p_id];
            let old_g = s.groups[old_p.group_id];
            assert(surviving.contains(old_p.group_id));
            if old_p.created_by == actor {
                lemma_erased_group_new_creator_valid(old_g, actor);
                assert(old_g.members.contains(actor));
                assert(s_next.groups[old_p.group_id].members.contains(new_p.created_by));
            } else {
                assert(old_g.members.contains(old_p.created_by));
                assert(s_next.groups[old_p.group_id].members.contains(new_p.created_by));
            }
            match old_p.target {
                RecipientTarget::AccountUser(u) => {
                    assert(u != actor);
                    assert(old_g.members.contains(u));
                    assert(s_next.groups[old_p.group_id].members.contains(u));
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    assert(s.managed_persons.contains_key(mp_id));
                    assert(s.managed_persons[mp_id].group_id == old_p.group_id);
                    assert(s_next.managed_persons.contains_key(mp_id));
                }
                RecipientTarget::Subgroup(sg_id) => {
                    assert(s.subgroups.contains_key(sg_id));
                    assert(s.subgroups[sg_id].group_id == old_p.group_id);
                    assert(s_next.subgroups.contains_key(sg_id));
                }
            }
            match new_p.claimed_by {
                Some(buyer) => {
                    assert(old_p.claimed_by == Some(buyer));
                    assert(buyer != actor);
                    assert(old_g.members.contains(buyer));
                    assert(s_next.groups[old_p.group_id].members.contains(buyer));
                    assert(!is_recipient(s, old_p, buyer));
                    match new_p.target {
                        RecipientTarget::AccountUser(_) => {}
                        RecipientTarget::ManagedPerson(_) => {}
                        RecipientTarget::Subgroup(sg_id) => {
                            assert(!s.subgroups[sg_id].account_members.contains(buyer));
                            assert(!s_next.subgroups[sg_id].account_members.contains(buyer));
                        }
                    }
                    assert(!is_recipient(s_next, new_p, buyer));
                }
                None => {}
            }
        }
    }

    assert(wf_budgets(s_next)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_next.budgets.contains_key(key) implies {
            let b = s_next.budgets[key];
            &&& b.owner == key.1
            &&& s_next.groups.contains_key(key.0)
            &&& s_next.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(surviving.contains(key.0));
            assert(key.1 != actor);
            assert(s.groups[key.0].members.contains(key.1));
            assert(s_next.groups[key.0].members.contains(key.1));
            let b = s.budgets[key];
            assert forall|sg_id: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(sg_id) implies
                s_next.subgroups.contains_key(sg_id) && s_next.subgroups[sg_id].group_id == key.0
            by {
                assert(s.subgroups.contains_key(sg_id));
                assert(s.subgroups[sg_id].group_id == key.0);
            }
        }
    }

    assert(wf_consents(s_next)) by {
        assert forall|u: UserId| #[trigger] s_next.consents.contains_key(u) implies {
            let c = s_next.consents[u];
            &&& c.necessary == true
            &&& (c.gpc_applied ==> (!c.preferences && !c.external_media))
        } by {
            assert(s.consents.contains_key(u));
            assert(s_next.consents[u] == s.consents[u]);
        }
    }

    // Prove zero-residual creator checks and creator transfer guarantees
    assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies {
        let g = s_next.groups[g_id];
        &&& !g.members.contains(actor)
        &&& !g.admins.contains(actor)
        &&& !g.admin_reveal_own_claims.contains(actor)
        &&& g.created_by != actor
    } by {
        let old_g = s.groups[g_id];
        if !old_g.members.contains(actor) {
            assert(old_g.created_by != actor);
            assert(!old_g.admins.contains(actor));
            assert(!old_g.admin_reveal_own_claims.contains(actor));
        } else {
            lemma_erased_group_new_creator_valid(old_g, actor);
        }
    }

    assert forall|mp_id: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(mp_id)
        implies s_next.managed_persons[mp_id].created_by != actor
    by {
        let old_mp = s.managed_persons[mp_id];
        if old_mp.created_by == actor {
            lemma_erased_group_new_creator_valid(s.groups[old_mp.group_id], actor);
        }
    }

    assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies
        s_next.presents[p_id].created_by != actor
    by {
        let old_p = s.presents[p_id];
        if old_p.created_by == actor {
            lemma_erased_group_new_creator_valid(s.groups[old_p.group_id], actor);
        }
    }

    assert forall|g_id: GroupId|
        #[trigger] s_next.groups.contains_key(g_id) && s.groups[g_id].created_by == actor
    implies {
        let old_g = s.groups[g_id];
        let new_g = s_next.groups[g_id];
        &&& (!old_g.admins.remove(actor).is_empty()
            ==> old_g.admins.remove(actor).contains(new_g.created_by))
        &&& (old_g.admins.remove(actor).is_empty()
            ==> old_g.members.remove(actor).contains(new_g.created_by)
                && new_g.admins.contains(new_g.created_by))
    } by {
        let old_g = s.groups[g_id];
        assert(old_g.members.contains(actor));
        lemma_erased_group_new_creator_valid(old_g, actor);
    }
}

/// Theorem 36 (GDPR Art. 17 Erasure Strictly Isolates Unrelated Groups & Preserves Other Users):
/// Proves `erase_user_account(s, actor)` for any `other != actor`:
/// 1. Unrelated groups (`!s.groups[g_id].members.contains(actor)`) and ALL of their managed
///    persons, subgroups, presents, and budgets are 100% preserved verbatim.
/// 2. In any surviving group, `other`'s membership, admin role, and reveal flag are unchanged.
/// 3. `other`'s budgets in all surviving groups are preserved verbatim.
/// 4. `other`'s personal wishes (`AccountUser(other)`) in surviving groups are preserved.
/// 5. `other`'s claims (`claimed_by == Some(other)`) on non-erased presents preserve exact
///    `claimed_by` and `purchased` status.
/// 6. `other`'s consent record and `mail_prefs` are preserved verbatim.
pub proof fn lemma_gdpr_art17_erasure_preserves_other_users_and_groups(
    s: SystemState,
    actor: UserId,
    other: UserId,
)
    requires
        wf(s),
        other != actor,
    ensures
        ({
            let s_next = erase_user_account(s, actor);
            // 1. Unrelated groups 100% preserved
            &&& (forall|g_id: GroupId|
                #[trigger] s.groups.contains_key(g_id)
                    && !s.groups[g_id].members.contains(actor)
                    ==> s_next.groups.contains_key(g_id)
                        && s_next.groups[g_id] == s.groups[g_id])
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] s.managed_persons.contains_key(mp_id)
                    && !s.groups[s.managed_persons[mp_id].group_id].members.contains(actor)
                    ==> s_next.managed_persons.contains_key(mp_id)
                        && s_next.managed_persons[mp_id] == s.managed_persons[mp_id])
            &&& (forall|sg_id: SubgroupId|
                #[trigger] s.subgroups.contains_key(sg_id)
                    && !s.groups[s.subgroups[sg_id].group_id].members.contains(actor)
                    ==> s_next.subgroups.contains_key(sg_id)
                        && s_next.subgroups[sg_id] == s.subgroups[sg_id])
            &&& (forall|p_id: PresentId|
                #[trigger] s.presents.contains_key(p_id)
                    && !s.groups[s.presents[p_id].group_id].members.contains(actor)
                    ==> s_next.presents.contains_key(p_id)
                        && s_next.presents[p_id] == s.presents[p_id])
            &&& (forall|key: (GroupId, UserId)|
                #[trigger] s.budgets.contains_key(key)
                    && !s.groups[key.0].members.contains(actor)
                    ==> s_next.budgets.contains_key(key)
                        && s_next.budgets[key] == s.budgets[key])
            // 2. Other member's membership, admin role, and reveal flag preserved in surviving groups
            &&& (forall|g_id: GroupId|
                #[trigger] s_next.groups.contains_key(g_id) ==> {
                    let old_g = s.groups[g_id];
                    let new_g = s_next.groups[g_id];
                    &&& (new_g.members.contains(other) == old_g.members.contains(other))
                    &&& (old_g.admins.contains(other) ==> new_g.admins.contains(other))
                    &&& (new_g.admin_reveal_own_claims.contains(other)
                        == old_g.admin_reveal_own_claims.contains(other))
                })
            // 3. Other user's budgets in surviving groups preserved verbatim
            &&& (forall|g_id: GroupId|
                #[trigger] s.budgets.contains_key((g_id, other))
                    ==> s_next.groups.contains_key(g_id)
                        && s_next.budgets.contains_key((g_id, other))
                        && s_next.budgets[(g_id, other)] == s.budgets[(g_id, other)])
            // 4. Other user's personal wishes preserved (since other != actor keeps group alive!)
            &&& (forall|p_id: PresentId|
                #[trigger] s.presents.contains_key(p_id)
                    && s.presents[p_id].target == RecipientTarget::AccountUser(other) ==> {
                    &&& s_next.presents.contains_key(p_id)
                    &&& s_next.presents[p_id].target == RecipientTarget::AccountUser(other)
                    &&& s_next.presents[p_id].content_id == s.presents[p_id].content_id
                    &&& s_next.presents[p_id].price_cents == s.presents[p_id].price_cents
                })
            // 5. Other user's claims on non-erased presents preserved verbatim
            &&& (forall|p_id: PresentId|
                #[trigger] s.presents.contains_key(p_id)
                    && s.presents[p_id].claimed_by == Some(other)
                    && s.presents[p_id].target != RecipientTarget::AccountUser(actor) ==> {
                    &&& s_next.presents.contains_key(p_id)
                    &&& s_next.presents[p_id].claimed_by == Some(other)
                    &&& s_next.presents[p_id].purchased == s.presents[p_id].purchased
                })
            // 6. Other user's consent and mail_prefs preserved verbatim
            &&& (s_next.consents.contains_key(other) == s.consents.contains_key(other))
            &&& (s.consents.contains_key(other) ==> s_next.consents[other] == s.consents[other])
            &&& (s_next.mail_prefs.contains_key(other) == s.mail_prefs.contains_key(other))
            &&& (s.mail_prefs.contains_key(other)
                ==> s_next.mail_prefs[other] == s.mail_prefs[other])
            &&& user_mail_prefs(s_next, other) == user_mail_prefs(s, other)
        }),
{
    reveal(erase_user_account);
    reveal(surviving_groups_after_erasure);
    reveal(erased_group_new_creator);
    let s_next = erase_user_account(s, actor);
    let surviving = surviving_groups_after_erasure(s, actor);

    // Every unrelated group survives because its creator is a member != actor.
    assert forall|g_id: GroupId|
        #[trigger] s.groups.contains_key(g_id) && !s.groups[g_id].members.contains(actor)
    implies surviving.contains(g_id) by {
        let g = s.groups[g_id];
        assert(g.members.contains(g.created_by));
        assert(g.created_by != actor);
        assert(g.members.remove(actor).contains(g.created_by));
    }

    // Every managed person / subgroup / present / budget in an unrelated group is untouched.
    assert forall|mp_id: ManagedPersonId|
        #[trigger] s.managed_persons.contains_key(mp_id)
            && !s.groups[s.managed_persons[mp_id].group_id].members.contains(actor)
    implies s_next.managed_persons.contains_key(mp_id)
        && s_next.managed_persons[mp_id] == s.managed_persons[mp_id]
    by {
        let mp = s.managed_persons[mp_id];
        assert(surviving.contains(mp.group_id));
        assert(s.groups[mp.group_id].members.contains(mp.created_by));
        assert(mp.created_by != actor);
    }

    assert forall|sg_id: SubgroupId|
        #[trigger] s.subgroups.contains_key(sg_id)
            && !s.groups[s.subgroups[sg_id].group_id].members.contains(actor)
    implies s_next.subgroups.contains_key(sg_id)
        && s_next.subgroups[sg_id] == s.subgroups[sg_id]
    by {
        let sg = s.subgroups[sg_id];
        assert(surviving.contains(sg.group_id));
        assert(!sg.account_members.contains(actor));
    }

    assert forall|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id)
            && !s.groups[s.presents[p_id].group_id].members.contains(actor)
    implies s_next.presents.contains_key(p_id) && s_next.presents[p_id] == s.presents[p_id]
    by {
        let p = s.presents[p_id];
        let g = s.groups[p.group_id];
        assert(surviving.contains(p.group_id));
        assert(g.members.contains(p.created_by));
        assert(p.created_by != actor);
        assert(p.target != RecipientTarget::AccountUser(actor)) by {
            if p.target == RecipientTarget::AccountUser(actor) {
                assert(g.members.contains(actor));
            }
        }
        assert(p.claimed_by != Some(actor)) by {
            if p.claimed_by == Some(actor) {
                assert(g.members.contains(actor));
            }
        }
    }

    assert forall|key: (GroupId, UserId)|
        #[trigger] s.budgets.contains_key(key) && !s.groups[key.0].members.contains(actor)
    implies s_next.budgets.contains_key(key) && s_next.budgets[key] == s.budgets[key]
    by {
        assert(surviving.contains(key.0));
        assert(s.groups[key.0].members.contains(key.1));
        assert(key.1 != actor);
    }

    // Any group containing `other != actor` survives erasure!
    assert forall|g_id: GroupId|
        #[trigger] s.budgets.contains_key((g_id, other))
    implies s_next.groups.contains_key(g_id)
        && s_next.budgets.contains_key((g_id, other))
        && s_next.budgets[(g_id, other)] == s.budgets[(g_id, other)]
    by {
        assert(s.groups.contains_key(g_id));
        assert(s.groups[g_id].members.contains(other));
        assert(s.groups[g_id].members.remove(actor).contains(other));
        assert(surviving.contains(g_id));
    }

    assert forall|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id)
            && s.presents[p_id].target == RecipientTarget::AccountUser(other)
    implies s_next.presents.contains_key(p_id)
        && s_next.presents[p_id].target == RecipientTarget::AccountUser(other)
        && s_next.presents[p_id].content_id == s.presents[p_id].content_id
        && s_next.presents[p_id].price_cents == s.presents[p_id].price_cents
    by {
        let p = s.presents[p_id];
        assert(s.groups[p.group_id].members.contains(other));
        assert(s.groups[p.group_id].members.remove(actor).contains(other));
        assert(surviving.contains(p.group_id));
    }

    assert forall|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id)
            && s.presents[p_id].claimed_by == Some(other)
            && s.presents[p_id].target != RecipientTarget::AccountUser(actor)
    implies s_next.presents.contains_key(p_id)
        && s_next.presents[p_id].claimed_by == Some(other)
        && s_next.presents[p_id].purchased == s.presents[p_id].purchased
    by {
        let p = s.presents[p_id];
        assert(s.groups[p.group_id].members.contains(other));
        assert(s.groups[p.group_id].members.remove(actor).contains(other));
        assert(surviving.contains(p.group_id));
    }
}

/// Theorem 37 (Unified Multi-Country Compliance Trace Induction):
/// Across ANY arbitrary finite sequence of protocol actions `actions` (spanning all 25 actions
/// including `RecordConsent`, `CreateManagedPerson`, `UpdateManagedPerson`, `EraseUserAccount`,
/// `SetAdminRevealOwnClaims`, `SetMemberAdmin`, `DeleteGroup`, etc.), the reachable state
/// `s = run_trace(init_state(), actions)` unconditionally satisfies:
/// 1. Global well-formedness `wf(s)` and `wf_consents(s)`.
/// 2. COPPA / GDPR Art. 8 minor data minimization (zero minor emails, 100% parental attestation).
/// 3. Consent default-deny, GPC suppression, and `necessary == true` at any timestamp `now`.
/// 4. GDPR Art. 15(4) DSAR export Surprise-Shield blindness for every user (even unhidden admins!).
/// 5. Strict consent owner privacy (`view_consent(s, owner, viewer).is_some() ==> viewer == owner`).
pub proof fn lemma_compliance_invariants_inductive_across_traces(
    actions: Seq<Action>,
    user: UserId,
    now: nat,
)
    ensures
        ({
            let s = run_trace(init_state(), actions);
            &&& wf(s)
            &&& wf_consents(s)
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] s.managed_persons.contains_key(mp_id)
                    && s.managed_persons[mp_id].is_minor
                    ==> (!s.managed_persons[mp_id].has_email
                        && s.managed_persons[mp_id].parental_consent_attested))
            &&& effective_consent(s, user, now).necessary == true
            &&& (effective_consent(s, user, now).gpc_applied
                ==> (!consent_allows_preferences(s, user, now)
                    && !consent_allows_external_media(s, user, now)))
            &&& (forall|p_id: PresentId|
                #[trigger] export_user_data(s, user).my_wishes.contains_key(p_id)
                    ==> export_user_data(s, user).my_wishes[p_id].claimed_by.is_none()
                        && !export_user_data(s, user).my_wishes[p_id].purchased)
            &&& (forall|owner: UserId, viewer: UserId|
                #[trigger] view_consent(s, owner, viewer).is_some() ==> viewer == owner)
        }),
{
    reveal(wf_consents_map);
    reveal(export_user_data);
    lemma_trace_preserves_wf(actions);
}

// ============================================================================
// 9. Verified Executable Implementation (Refinement of Spec)
// ============================================================================

pub open spec fn opt_u64_to_nat(v: Option<u64>) -> Option<nat> {
    match v {
        Some(x) => Some(x as nat),
        None => None,
    }
}

/// Overflow-free executable `budget_status` refining exact `nat` specification
/// (1-to-1 aligned with production `src/domain/rules.rs::budget_status`).
pub fn exec_budget_status(budget: u64, committed: u64) -> (res: BudgetStatus)
    ensures
        res == budget_status(budget as nat, committed as nat),
{
    if committed > budget {
        BudgetStatus::Over
    } else if budget > 0 && (committed as u128) * 100u128 >= (budget as u128) * 85u128 {
        BudgetStatus::Near
    } else {
        BudgetStatus::Under
    }
}

/// Executable COPPA / GDPR Art. 8 minor data-minimization check,
/// refining `coppa_minor_valid(is_minor, has_email, parental_consent_attested)`.
pub fn exec_check_coppa_minor(
    is_minor: bool,
    has_email: bool,
    parental_consent_attested: bool,
) -> (res: Result<(), ProtocolError>)
    ensures
        res.is_ok() <==> coppa_minor_valid(is_minor, has_email, parental_consent_attested),
        res.is_err() ==> res == Err(ProtocolError::MinorPolicyViolation),
{
    if is_minor && (has_email || !parental_consent_attested) {
        Err(ProtocolError::MinorPolicyViolation)
    } else {
        Ok(())
    }
}

/// Executable default-deny consent record, refining `default_consent()`.
pub fn exec_default_consent() -> (res: ExecConsentRecord)
    ensures
        res@ == default_consent(),
{
    ExecConsentRecord {
        necessary: true,
        preferences: false,
        external_media: false,
        gpc_applied: false,
        expires_at: 0,
    }
}

/// Executable default mail preferences (all enabled), refining `default_mail_preferences()`.
pub fn exec_default_mail_preferences() -> (res: MailPreferences)
    ensures
        res == default_mail_preferences(),
{
    MailPreferences {
        all_emails_enabled: true,
        notify_invites_and_membership: true,
        notify_wishlist_updates: true,
        notify_gift_coordination: true,
        notify_circle_lifecycle: true,
    }
}

/// Executable category preference check, refining `mail_event_category_enabled`.
pub fn exec_mail_event_category_enabled(
    prefs: MailPreferences,
    kind: MailEventKind,
) -> (res: bool)
    ensures
        res == mail_event_category_enabled(prefs, kind),
{
    match kind {
        MailEventKind::CircleInvite | MailEventKind::MemberJoined => {
            prefs.notify_invites_and_membership
        }
        MailEventKind::WishAdded | MailEventKind::WishlistReminder => {
            prefs.notify_wishlist_updates
        }
        MailEventKind::ClaimedWishEdited
        | MailEventKind::ClaimedWishRemoved
        | MailEventKind::ClaimReleased => prefs.notify_gift_coordination,
        MailEventKind::GroupDeleted => prefs.notify_circle_lifecycle,
        MailEventKind::ShoppingListSummary | MailEventKind::TestEmail => false,
    }
}

/// Executable automatic mail delivery gate, refining `should_deliver_auto_mail`.
pub fn exec_should_deliver_auto_mail(
    prefs: MailPreferences,
    kind: MailEventKind,
) -> (res: bool)
    ensures
        res == should_deliver_auto_mail(prefs, kind),
{
    prefs.all_emails_enabled && exec_mail_event_category_enabled(prefs, kind)
}

/// Executable claim-sensitivity check, refining `kind_reveals_claim_info`.
pub fn exec_kind_reveals_claim_info(kind: MailEventKind) -> (res: bool)
    ensures
        res == kind_reveals_claim_info(kind),
{
    match kind {
        MailEventKind::ClaimedWishEdited
        | MailEventKind::ClaimedWishRemoved
        | MailEventKind::ClaimReleased
        | MailEventKind::ShoppingListSummary => true,
        MailEventKind::CircleInvite
        | MailEventKind::WishlistReminder
        | MailEventKind::TestEmail
        | MailEventKind::MemberJoined
        | MailEventKind::WishAdded
        | MailEventKind::GroupDeleted => false,
    }
}

/// Executable personal mail delivery log projection, refining `personal_mail_log_view`.
pub fn exec_personal_mail_log_view(
    logs: &Vec<MailDeliveryLogEntry>,
    viewer: UserId,
) -> (res: Vec<MailDeliveryLogEntry>)
    ensures
        res@ == personal_mail_log_view(logs@, viewer),
{
    let mut res: Vec<MailDeliveryLogEntry> = Vec::new();
    let mut i: usize = 0;
    while i < logs.len()
        invariant
            0 <= i <= logs.len(),
            res@ == personal_mail_log_view(logs@.subrange(0, i as int), viewer),
        decreases logs.len() - i,
    {
        let entry = logs[i];
        let ghost next_prefix = logs@.subrange(0, (i + 1) as int);
        assert(next_prefix.drop_last() =~= logs@.subrange(0, i as int));
        assert(next_prefix.last() == entry);
        if entry.owner == viewer {
            res.push(entry);
        }
        i += 1;
    }
    assert(logs@.subrange(0, logs.len() as int) =~= logs@);
    res
}

#[derive(Clone)]
pub struct ExecGroup {
    pub id: GroupId,
    pub created_by: UserId,
    pub members: Vec<UserId>,
    pub admins: Vec<UserId>,
    pub admin_reveal_own_claims: Vec<UserId>,
}

impl View for ExecGroup {
    type V = Group;

    open spec fn view(&self) -> Group {
        Group {
            id: self.id,
            created_by: self.created_by,
            members: self.members@.to_set(),
            admins: self.admins@.to_set(),
            admin_reveal_own_claims: self.admin_reveal_own_claims@.to_set(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecDeleteGroupPreview {
    pub member_count: usize,
    pub managed_person_count: usize,
    pub subgroup_count: usize,
    pub present_count: usize,
    pub actor_claimed_count: usize,
    pub visible_other_claimed_count: usize,
}

impl View for ExecDeleteGroupPreview {
    type V = DeleteGroupPreview;

    open spec fn view(&self) -> DeleteGroupPreview {
        DeleteGroupPreview {
            member_count: self.member_count as nat,
            managed_person_count: self.managed_person_count as nat,
            subgroup_count: self.subgroup_count as nat,
            present_count: self.present_count as nat,
            actor_claimed_count: self.actor_claimed_count as nat,
            visible_other_claimed_count: self.visible_other_claimed_count as nat,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecManagedPerson {
    pub id: ManagedPersonId,
    pub group_id: GroupId,
    pub created_by: UserId,
    pub is_minor: bool,
    pub has_email: bool,
    pub parental_consent_attested: bool,
}

impl View for ExecManagedPerson {
    type V = ManagedPerson;

    open spec fn view(&self) -> ManagedPerson {
        ManagedPerson {
            id: self.id,
            group_id: self.group_id,
            created_by: self.created_by,
            is_minor: self.is_minor,
            has_email: self.has_email,
            parental_consent_attested: self.parental_consent_attested,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecConsentRecord {
    pub necessary: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_applied: bool,
    pub expires_at: u64,
}

impl View for ExecConsentRecord {
    type V = ConsentRecord;

    open spec fn view(&self) -> ConsentRecord {
        ConsentRecord {
            necessary: self.necessary,
            preferences: self.preferences,
            external_media: self.external_media,
            gpc_applied: self.gpc_applied,
            expires_at: self.expires_at as nat,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecConsentEntry {
    pub user_id: UserId,
    pub record: ExecConsentRecord,
}

pub open spec fn opt_consent_view(c: Option<ExecConsentRecord>) -> Option<ConsentRecord> {
    match c {
        Some(r) => Some(r@),
        None => None,
    }
}

#[verifier::opaque]
pub open spec fn unique_consent_users(cs: Seq<ExecConsentEntry>) -> bool {
    forall|i: int, j: int|
        0 <= i < cs.len() && 0 <= j < cs.len() && i != j ==> cs[i].user_id != cs[j].user_id
}

pub open spec fn consents_to_map(cs: Seq<ExecConsentEntry>) -> Map<UserId, ConsentRecord>
    decreases cs.len(),
{
    if cs.len() == 0 {
        Map::empty()
    } else {
        consents_to_map(cs.drop_last()).insert(cs.last().user_id, cs.last().record@)
    }
}

pub open spec fn unique_exported_membership_ids(ms: Seq<ExportedGroupMembership>) -> bool {
    forall|i: int, j: int|
        0 <= i < ms.len() && 0 <= j < ms.len() && i != j ==> ms[i].group_id != ms[j].group_id
}

pub open spec fn exported_memberships_to_map(
    ms: Seq<ExportedGroupMembership>,
) -> Map<GroupId, ExportedGroupMembership>
    decreases ms.len(),
{
    if ms.len() == 0 {
        Map::empty()
    } else {
        exported_memberships_to_map(ms.drop_last()).insert(ms.last().group_id, ms.last())
    }
}

pub open spec fn unique_exported_budget_group_ids(bs: Seq<ExecBudgetRecord>) -> bool {
    forall|i: int, j: int|
        0 <= i < bs.len() && 0 <= j < bs.len() && i != j ==> bs[i].group_id != bs[j].group_id
}

pub open spec fn exported_budgets_to_map(bs: Seq<ExecBudgetRecord>) -> Map<GroupId, BudgetPlan>
    decreases bs.len(),
{
    if bs.len() == 0 {
        Map::empty()
    } else {
        exported_budgets_to_map(bs.drop_last()).insert(bs.last().group_id, bs.last()@)
    }
}

pub open spec fn unique_present_view_ids(vs: Seq<ExecPresentView>) -> bool {
    forall|i: int, j: int|
        0 <= i < vs.len() && 0 <= j < vs.len() && i != j ==> vs[i].id != vs[j].id
}

pub open spec fn present_views_to_map(vs: Seq<ExecPresentView>) -> Map<PresentId, PresentView>
    decreases vs.len(),
{
    if vs.len() == 0 {
        Map::empty()
    } else {
        present_views_to_map(vs.drop_last()).insert(vs.last().id, vs.last()@)
    }
}

/// Concrete executable GDPR Art. 15 / 20 portable user data export view.
#[derive(Clone)]
pub struct ExecUserDataExportView {
    pub owner: UserId,
    pub consent: Option<ExecConsentRecord>,
    pub mail_prefs: MailPreferences,
    pub group_memberships: Vec<ExportedGroupMembership>,
    pub private_budgets: Vec<ExecBudgetRecord>,
    pub own_claims: Vec<ExecPresentView>,
    pub my_wishes: Vec<ExecPresentView>,
}

impl View for ExecUserDataExportView {
    type V = UserDataExportView;

    open spec fn view(&self) -> UserDataExportView {
        UserDataExportView {
            owner: self.owner,
            consent: opt_consent_view(self.consent),
            mail_prefs: self.mail_prefs,
            group_memberships: exported_memberships_to_map(self.group_memberships@),
            private_budgets: exported_budgets_to_map(self.private_budgets@),
            own_claims: present_views_to_map(self.own_claims@),
            my_wishes: present_views_to_map(self.my_wishes@),
        }
    }
}

#[derive(Clone)]
pub struct ExecSubgroup {
    pub id: SubgroupId,
    pub group_id: GroupId,
    pub account_members: Vec<UserId>,
    pub managed_members: Vec<ManagedPersonId>,
}

impl View for ExecSubgroup {
    type V = Subgroup;

    open spec fn view(&self) -> Subgroup {
        Subgroup {
            id: self.id,
            group_id: self.group_id,
            account_members: self.account_members@.to_set(),
            managed_members: self.managed_members@.to_set(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecPresent {
    pub id: PresentId,
    pub group_id: GroupId,
    pub target: RecipientTarget,
    pub created_by: UserId,
    pub content_id: ContentId,
    pub price_cents: Option<u64>,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

impl View for ExecPresent {
    type V = Present;

    open spec fn view(&self) -> Present {
        Present {
            id: self.id,
            group_id: self.group_id,
            target: self.target,
            created_by: self.created_by,
            content_id: self.content_id,
            price_cents: opt_u64_to_nat(self.price_cents),
            claimed_by: self.claimed_by,
            purchased: self.purchased,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecPresentView {
    pub id: PresentId,
    pub target: RecipientTarget,
    pub created_by: UserId,
    pub content_id: ContentId,
    pub price_cents: Option<u64>,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

impl View for ExecPresentView {
    type V = PresentView;

    open spec fn view(&self) -> PresentView {
        PresentView {
            id: self.id,
            target: self.target,
            created_by: self.created_by,
            content_id: self.content_id,
            price_cents: opt_u64_to_nat(self.price_cents),
            claimed_by: self.claimed_by,
            purchased: self.purchased,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecSubgroupBudgetEntry {
    pub subgroup_id: SubgroupId,
    pub limit_cents: u64,
}

#[derive(Clone)]
pub struct ExecBudgetRecord {
    pub group_id: GroupId,
    pub owner: UserId,
    pub total_budget: Option<u64>,
    pub subgroup_budgets: Vec<ExecSubgroupBudgetEntry>,
}

pub open spec fn unique_sg_budget_ids(es: Seq<ExecSubgroupBudgetEntry>) -> bool {
    forall|i: int, j: int|
        0 <= i < es.len() && 0 <= j < es.len() && i != j ==> es[i].subgroup_id != es[j].subgroup_id
}

pub open spec fn subgroup_budgets_to_map(es: Seq<ExecSubgroupBudgetEntry>) -> Map<SubgroupId, nat>
    decreases es.len(),
{
    if es.len() == 0 {
        Map::empty()
    } else {
        subgroup_budgets_to_map(es.drop_last())
            .insert(es.last().subgroup_id, es.last().limit_cents as nat)
    }
}

impl View for ExecBudgetRecord {
    type V = BudgetPlan;

    open spec fn view(&self) -> BudgetPlan {
        BudgetPlan {
            owner: self.owner,
            total_budget: opt_u64_to_nat(self.total_budget),
            subgroup_budgets: subgroup_budgets_to_map(self.subgroup_budgets@),
        }
    }
}

pub open spec fn unique_u64(v: Seq<u64>) -> bool {
    forall|i: int, j: int|
        0 <= i < v.len() && 0 <= j < v.len() && i != j ==> v[i] != v[j]
}

pub open spec fn unique_group_ids(gs: Seq<ExecGroup>) -> bool {
    forall|i: int, j: int|
        0 <= i < gs.len() && 0 <= j < gs.len() && i != j ==> gs[i].id != gs[j].id
}

pub open spec fn unique_group_members(gs: Seq<ExecGroup>) -> bool {
    forall|i: int| 0 <= i < gs.len() ==> unique_u64(#[trigger] gs[i].members@)
}

pub open spec fn unique_managed_person_ids(mps: Seq<ExecManagedPerson>) -> bool {
    forall|i: int, j: int|
        0 <= i < mps.len() && 0 <= j < mps.len() && i != j ==> mps[i].id != mps[j].id
}

pub open spec fn unique_subgroup_ids(sgs: Seq<ExecSubgroup>) -> bool {
    forall|i: int, j: int|
        0 <= i < sgs.len() && 0 <= j < sgs.len() && i != j ==> sgs[i].id != sgs[j].id
}

pub open spec fn unique_present_ids(ps: Seq<ExecPresent>) -> bool {
    forall|i: int, j: int|
        0 <= i < ps.len() && 0 <= j < ps.len() && i != j ==> ps[i].id != ps[j].id
}

pub open spec fn unique_budget_keys(bs: Seq<ExecBudgetRecord>) -> bool {
    &&& (forall|i: int, j: int|
        0 <= i < bs.len() && 0 <= j < bs.len() && i != j
            ==> (bs[i].group_id, bs[i].owner) != (bs[j].group_id, bs[j].owner))
    &&& (forall|i: int| 0 <= i < bs.len() ==> unique_sg_budget_ids(#[trigger] bs[i].subgroup_budgets@))
}

pub open spec fn groups_to_map(gs: Seq<ExecGroup>) -> Map<GroupId, Group>
    decreases gs.len(),
{
    if gs.len() == 0 {
        Map::empty()
    } else {
        groups_to_map(gs.drop_last()).insert(gs.last().id, gs.last()@)
    }
}

pub open spec fn managed_persons_to_map(
    mps: Seq<ExecManagedPerson>,
) -> Map<ManagedPersonId, ManagedPerson>
    decreases mps.len(),
{
    if mps.len() == 0 {
        Map::empty()
    } else {
        managed_persons_to_map(mps.drop_last()).insert(mps.last().id, mps.last()@)
    }
}

pub open spec fn subgroups_to_map(sgs: Seq<ExecSubgroup>) -> Map<SubgroupId, Subgroup>
    decreases sgs.len(),
{
    if sgs.len() == 0 {
        Map::empty()
    } else {
        subgroups_to_map(sgs.drop_last()).insert(sgs.last().id, sgs.last()@)
    }
}

pub open spec fn presents_to_map(ps: Seq<ExecPresent>) -> Map<PresentId, Present>
    decreases ps.len(),
{
    if ps.len() == 0 {
        Map::empty()
    } else {
        presents_to_map(ps.drop_last()).insert(ps.last().id, ps.last()@)
    }
}

pub open spec fn budgets_to_map(bs: Seq<ExecBudgetRecord>) -> Map<(GroupId, UserId), BudgetPlan>
    decreases bs.len(),
{
    if bs.len() == 0 {
        Map::empty()
    } else {
        budgets_to_map(bs.drop_last()).insert((bs.last().group_id, bs.last().owner), bs.last()@)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecMailPrefEntry {
    pub user_id: UserId,
    pub prefs: MailPreferences,
}

pub open spec fn unique_mail_pref_users(ms: Seq<ExecMailPrefEntry>) -> bool {
    forall|i: int, j: int|
        0 <= i < ms.len() && 0 <= j < ms.len() && i != j ==> ms[i].user_id != ms[j].user_id
}

pub open spec fn mail_prefs_to_map(ms: Seq<ExecMailPrefEntry>) -> Map<UserId, MailPreferences>
    decreases ms.len(),
{
    if ms.len() == 0 {
        Map::empty()
    } else {
        mail_prefs_to_map(ms.drop_last()).insert(ms.last().user_id, ms.last().prefs)
    }
}

proof fn lemma_mail_prefs_to_map_lookup(ms: Seq<ExecMailPrefEntry>, user_id: UserId)
    requires
        unique_mail_pref_users(ms),
    ensures
        mail_prefs_to_map(ms).contains_key(user_id)
            <==> (exists|i: int| 0 <= i < ms.len() && ms[i].user_id == user_id),
        forall|i: int|
            0 <= i < ms.len() && ms[i].user_id == user_id
                ==> mail_prefs_to_map(ms).contains_key(user_id)
                    && mail_prefs_to_map(ms)[user_id] == ms[i].prefs,
    decreases ms.len(),
{
    if ms.len() > 0 {
        let prefix = ms.drop_last();
        assert(unique_mail_pref_users(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].user_id != prefix[j].user_id
            by {
                assert(prefix[i] == ms[i]);
                assert(prefix[j] == ms[j]);
            }
        }
        lemma_mail_prefs_to_map_lookup(prefix, user_id);
        let last_idx = ms.len() - 1;
        if ms[last_idx].user_id == user_id {
            assert(0 <= last_idx < ms.len() && ms[last_idx].user_id == user_id);
            assert forall|i: int|
                0 <= i < ms.len() && ms[i].user_id == user_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(ms[i].user_id != ms[last_idx].user_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < ms.len() && ms[i].user_id == user_id {
                let i = choose|i: int| 0 <= i < ms.len() && ms[i].user_id == user_id;
                assert(i < prefix.len());
                assert(prefix[i] == ms[i]);
            }
            if mail_prefs_to_map(ms).contains_key(user_id) {
                assert(mail_prefs_to_map(prefix).contains_key(user_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].user_id == user_id;
                assert(ms[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_mail_prefs_to_map_update(
    ms: Seq<ExecMailPrefEntry>,
    idx: int,
    new_e: ExecMailPrefEntry,
)
    requires
        unique_mail_pref_users(ms),
        0 <= idx < ms.len(),
        new_e.user_id == ms[idx].user_id,
    ensures
        unique_mail_pref_users(ms.update(idx, new_e)),
        mail_prefs_to_map(ms.update(idx, new_e))
            =~= mail_prefs_to_map(ms).insert(new_e.user_id, new_e.prefs),
{
    let ms2 = ms.update(idx, new_e);
    assert(unique_mail_pref_users(ms2)) by {
        assert forall|i: int, j: int|
            0 <= i < ms2.len() && 0 <= j < ms2.len() && i != j
            implies ms2[i].user_id != ms2[j].user_id
        by {
            assert(ms2[i].user_id == ms[i].user_id);
            assert(ms2[j].user_id == ms[j].user_id);
        }
    }
    let m1 = mail_prefs_to_map(ms2);
    let m2 = mail_prefs_to_map(ms).insert(new_e.user_id, new_e.prefs);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: UserId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_mail_prefs_to_map_lookup(ms, k);
            lemma_mail_prefs_to_map_lookup(ms2, k);
            if k == new_e.user_id {
                assert(ms2[idx].user_id == k);
                assert(ms[idx].user_id == k);
            } else {
                if exists|i: int| 0 <= i < ms.len() && ms[i].user_id == k {
                    let i = choose|i: int| 0 <= i < ms.len() && ms[i].user_id == k;
                    assert(i != idx);
                    assert(ms2[i] == ms[i]);
                }
                if exists|i: int| 0 <= i < ms2.len() && ms2[i].user_id == k {
                    let i = choose|i: int| 0 <= i < ms2.len() && ms2[i].user_id == k;
                    assert(i != idx);
                    assert(ms[i] == ms2[i]);
                }
            }
        }
    }
    assert forall|k: UserId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_mail_prefs_to_map_lookup(ms, k);
        lemma_mail_prefs_to_map_lookup(ms2, k);
        if k == new_e.user_id {
            assert(ms2[idx].user_id == k);
            assert(ms[idx].user_id == k);
        } else {
            let i = choose|i: int| 0 <= i < ms2.len() && ms2[i].user_id == k;
            assert(i != idx);
            assert(ms[i] == ms2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_consents_to_map_lookup(cs: Seq<ExecConsentEntry>, user_id: UserId)
    requires
        unique_consent_users(cs),
    ensures
        consents_to_map(cs).contains_key(user_id)
            <==> (exists|i: int| 0 <= i < cs.len() && cs[i].user_id == user_id),
        forall|i: int|
            0 <= i < cs.len() && cs[i].user_id == user_id
                ==> consents_to_map(cs).contains_key(user_id)
                    && consents_to_map(cs)[user_id] == cs[i].record@,
    decreases cs.len(),
{
    reveal(unique_consent_users);
    if cs.len() > 0 {
        let prefix = cs.drop_last();
        assert(unique_consent_users(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].user_id != prefix[j].user_id
            by {
                assert(prefix[i] == cs[i]);
                assert(prefix[j] == cs[j]);
            }
        }
        lemma_consents_to_map_lookup(prefix, user_id);
        let last_idx = cs.len() - 1;
        if cs[last_idx].user_id == user_id {
            assert(0 <= last_idx < cs.len() && cs[last_idx].user_id == user_id);
            assert forall|i: int|
                0 <= i < cs.len() && cs[i].user_id == user_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(cs[i].user_id != cs[last_idx].user_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < cs.len() && cs[i].user_id == user_id {
                let i = choose|i: int| 0 <= i < cs.len() && cs[i].user_id == user_id;
                assert(i < prefix.len());
                assert(prefix[i] == cs[i]);
            }
            if consents_to_map(cs).contains_key(user_id) {
                assert(consents_to_map(prefix).contains_key(user_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].user_id == user_id;
                assert(cs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_consents_to_map_update(
    cs: Seq<ExecConsentEntry>,
    idx: int,
    new_e: ExecConsentEntry,
)
    requires
        unique_consent_users(cs),
        0 <= idx < cs.len(),
        new_e.user_id == cs[idx].user_id,
    ensures
        unique_consent_users(cs.update(idx, new_e)),
        consents_to_map(cs.update(idx, new_e))
            =~= consents_to_map(cs).insert(new_e.user_id, new_e.record@),
{
    reveal(unique_consent_users);
    let cs2 = cs.update(idx, new_e);
    assert(unique_consent_users(cs2)) by {
        assert forall|i: int, j: int|
            0 <= i < cs2.len() && 0 <= j < cs2.len() && i != j
            implies cs2[i].user_id != cs2[j].user_id
        by {
            assert(cs2[i].user_id == cs[i].user_id);
            assert(cs2[j].user_id == cs[j].user_id);
        }
    }
    let m1 = consents_to_map(cs2);
    let m2 = consents_to_map(cs).insert(new_e.user_id, new_e.record@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: UserId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_consents_to_map_lookup(cs, k);
            lemma_consents_to_map_lookup(cs2, k);
            if k == new_e.user_id {
                assert(cs2[idx].user_id == k);
                assert(cs[idx].user_id == k);
            } else {
                if exists|i: int| 0 <= i < cs.len() && cs[i].user_id == k {
                    let i = choose|i: int| 0 <= i < cs.len() && cs[i].user_id == k;
                    assert(i != idx);
                    assert(cs2[i] == cs[i]);
                }
                if exists|i: int| 0 <= i < cs2.len() && cs2[i].user_id == k {
                    let i = choose|i: int| 0 <= i < cs2.len() && cs2[i].user_id == k;
                    assert(i != idx);
                    assert(cs[i] == cs2[i]);
                }
            }
        }
    }
    assert forall|k: UserId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_consents_to_map_lookup(cs, k);
        lemma_consents_to_map_lookup(cs2, k);
        if k == new_e.user_id {
            assert(cs2[idx].user_id == k);
            assert(cs[idx].user_id == k);
        } else {
            let i = choose|i: int| 0 <= i < cs2.len() && cs2[i].user_id == k;
            assert(i != idx);
            assert(cs[i] == cs2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_exported_memberships_to_map_lookup(
    ms: Seq<ExportedGroupMembership>,
    g_id: GroupId,
)
    requires
        unique_exported_membership_ids(ms),
    ensures
        exported_memberships_to_map(ms).contains_key(g_id)
            <==> (exists|i: int| 0 <= i < ms.len() && ms[i].group_id == g_id),
        forall|i: int|
            0 <= i < ms.len() && ms[i].group_id == g_id
                ==> exported_memberships_to_map(ms).contains_key(g_id)
                    && exported_memberships_to_map(ms)[g_id] == ms[i],
    decreases ms.len(),
{
    if ms.len() > 0 {
        let prefix = ms.drop_last();
        assert(unique_exported_membership_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].group_id != prefix[j].group_id
            by {
                assert(prefix[i] == ms[i]);
                assert(prefix[j] == ms[j]);
            }
        }
        lemma_exported_memberships_to_map_lookup(prefix, g_id);
        let last_idx = ms.len() - 1;
        if ms[last_idx].group_id == g_id {
            assert(0 <= last_idx < ms.len() && ms[last_idx].group_id == g_id);
            assert forall|i: int|
                0 <= i < ms.len() && ms[i].group_id == g_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(ms[i].group_id != ms[last_idx].group_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < ms.len() && ms[i].group_id == g_id {
                let i = choose|i: int| 0 <= i < ms.len() && ms[i].group_id == g_id;
                assert(i < prefix.len());
                assert(prefix[i] == ms[i]);
            }
            if exported_memberships_to_map(ms).contains_key(g_id) {
                assert(exported_memberships_to_map(prefix).contains_key(g_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].group_id == g_id;
                assert(ms[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_exported_budgets_to_map_lookup(bs: Seq<ExecBudgetRecord>, g_id: GroupId)
    requires
        unique_exported_budget_group_ids(bs),
    ensures
        exported_budgets_to_map(bs).contains_key(g_id)
            <==> (exists|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id),
        forall|i: int|
            0 <= i < bs.len() && bs[i].group_id == g_id
                ==> exported_budgets_to_map(bs).contains_key(g_id)
                    && exported_budgets_to_map(bs)[g_id] == bs[i]@,
    decreases bs.len(),
{
    if bs.len() > 0 {
        let prefix = bs.drop_last();
        assert(unique_exported_budget_group_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].group_id != prefix[j].group_id
            by {
                assert(prefix[i] == bs[i]);
                assert(prefix[j] == bs[j]);
            }
        }
        lemma_exported_budgets_to_map_lookup(prefix, g_id);
        let last_idx = bs.len() - 1;
        if bs[last_idx].group_id == g_id {
            assert(0 <= last_idx < bs.len() && bs[last_idx].group_id == g_id);
            assert forall|i: int|
                0 <= i < bs.len() && bs[i].group_id == g_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(bs[i].group_id != bs[last_idx].group_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id {
                let i = choose|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id;
                assert(i < prefix.len());
                assert(prefix[i] == bs[i]);
            }
            if exported_budgets_to_map(bs).contains_key(g_id) {
                assert(exported_budgets_to_map(prefix).contains_key(g_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].group_id == g_id;
                assert(bs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_present_views_to_map_lookup(vs: Seq<ExecPresentView>, p_id: PresentId)
    requires
        unique_present_view_ids(vs),
    ensures
        present_views_to_map(vs).contains_key(p_id)
            <==> (exists|i: int| 0 <= i < vs.len() && vs[i].id == p_id),
        forall|i: int|
            0 <= i < vs.len() && vs[i].id == p_id
                ==> present_views_to_map(vs).contains_key(p_id)
                    && present_views_to_map(vs)[p_id] == vs[i]@,
    decreases vs.len(),
{
    if vs.len() > 0 {
        let prefix = vs.drop_last();
        assert(unique_present_view_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].id != prefix[j].id
            by {
                assert(prefix[i] == vs[i]);
                assert(prefix[j] == vs[j]);
            }
        }
        lemma_present_views_to_map_lookup(prefix, p_id);
        let last_idx = vs.len() - 1;
        if vs[last_idx].id == p_id {
            assert(0 <= last_idx < vs.len() && vs[last_idx].id == p_id);
            assert forall|i: int|
                0 <= i < vs.len() && vs[i].id == p_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(vs[i].id != vs[last_idx].id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < vs.len() && vs[i].id == p_id {
                let i = choose|i: int| 0 <= i < vs.len() && vs[i].id == p_id;
                assert(i < prefix.len());
                assert(prefix[i] == vs[i]);
            }
            if present_views_to_map(vs).contains_key(p_id) {
                assert(present_views_to_map(prefix).contains_key(p_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].id == p_id;
                assert(vs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_managed_persons_to_map_update(
    mps: Seq<ExecManagedPerson>,
    idx: int,
    new_mp: ExecManagedPerson,
)
    requires
        unique_managed_person_ids(mps),
        0 <= idx < mps.len(),
        new_mp.id == mps[idx].id,
    ensures
        unique_managed_person_ids(mps.update(idx, new_mp)),
        managed_persons_to_map(mps.update(idx, new_mp))
            =~= managed_persons_to_map(mps).insert(new_mp.id, new_mp@),
{
    let mps2 = mps.update(idx, new_mp);
    assert(unique_managed_person_ids(mps2)) by {
        assert forall|i: int, j: int|
            0 <= i < mps2.len() && 0 <= j < mps2.len() && i != j
            implies mps2[i].id != mps2[j].id
        by {
            assert(mps2[i].id == mps[i].id);
            assert(mps2[j].id == mps[j].id);
        }
    }
    let m1 = managed_persons_to_map(mps2);
    let m2 = managed_persons_to_map(mps).insert(new_mp.id, new_mp@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: ManagedPersonId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_managed_persons_to_map_lookup(mps, k);
            lemma_managed_persons_to_map_lookup(mps2, k);
            if k == new_mp.id {
                assert(mps2[idx].id == k);
                assert(mps[idx].id == k);
            } else {
                if exists|i: int| 0 <= i < mps.len() && mps[i].id == k {
                    let i = choose|i: int| 0 <= i < mps.len() && mps[i].id == k;
                    assert(i != idx);
                    assert(mps2[i] == mps[i]);
                }
                if exists|i: int| 0 <= i < mps2.len() && mps2[i].id == k {
                    let i = choose|i: int| 0 <= i < mps2.len() && mps2[i].id == k;
                    assert(i != idx);
                    assert(mps[i] == mps2[i]);
                }
            }
        }
    }
    assert forall|k: ManagedPersonId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_managed_persons_to_map_lookup(mps, k);
        lemma_managed_persons_to_map_lookup(mps2, k);
        if k == new_mp.id {
            assert(mps2[idx].id == k);
            assert(mps[idx].id == k);
        } else {
            let i = choose|i: int| 0 <= i < mps2.len() && mps2[i].id == k;
            assert(i != idx);
            assert(mps[i] == mps2[i]);
        }
    }
    assert(m1 =~= m2);
}

// --- Refinement helper lemmas for Vec-backed maps ---

proof fn lemma_groups_to_map_lookup(gs: Seq<ExecGroup>, g_id: GroupId)
    requires
        unique_group_ids(gs),
    ensures
        groups_to_map(gs).contains_key(g_id)
            <==> (exists|i: int| 0 <= i < gs.len() && gs[i].id == g_id),
        forall|i: int|
            0 <= i < gs.len() && gs[i].id == g_id
                ==> groups_to_map(gs).contains_key(g_id) && groups_to_map(gs)[g_id] == gs[i]@,
    decreases gs.len(),
{
    if gs.len() > 0 {
        let prefix = gs.drop_last();
        assert(unique_group_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].id != prefix[j].id
            by {
                assert(prefix[i] == gs[i]);
                assert(prefix[j] == gs[j]);
            }
        }
        lemma_groups_to_map_lookup(prefix, g_id);
        let last_idx = gs.len() - 1;
        if gs[last_idx].id == g_id {
            assert(0 <= last_idx < gs.len() && gs[last_idx].id == g_id);
            assert forall|i: int| 0 <= i < gs.len() && gs[i].id == g_id implies i == last_idx by {
                if i != last_idx {
                    assert(gs[i].id != gs[last_idx].id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < gs.len() && gs[i].id == g_id {
                let i = choose|i: int| 0 <= i < gs.len() && gs[i].id == g_id;
                assert(i < prefix.len());
                assert(prefix[i] == gs[i]);
            }
            if groups_to_map(gs).contains_key(g_id) {
                assert(groups_to_map(prefix).contains_key(g_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].id == g_id;
                assert(gs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_groups_to_map_update(gs: Seq<ExecGroup>, idx: int, new_g: ExecGroup)
    requires
        unique_group_ids(gs),
        0 <= idx < gs.len(),
        new_g.id == gs[idx].id,
    ensures
        unique_group_ids(gs.update(idx, new_g)),
        groups_to_map(gs.update(idx, new_g)) =~= groups_to_map(gs).insert(new_g.id, new_g@),
{
    let gs2 = gs.update(idx, new_g);
    assert(unique_group_ids(gs2)) by {
        assert forall|i: int, j: int|
            0 <= i < gs2.len() && 0 <= j < gs2.len() && i != j
            implies gs2[i].id != gs2[j].id
        by {
            assert(gs2[i].id == gs[i].id);
            assert(gs2[j].id == gs[j].id);
        }
    }
    let m1 = groups_to_map(gs2);
    let m2 = groups_to_map(gs).insert(new_g.id, new_g@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: GroupId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_groups_to_map_lookup(gs, k);
            lemma_groups_to_map_lookup(gs2, k);
            if k == new_g.id {
                assert(gs2[idx].id == k);
                assert(gs[idx].id == k);
            } else {
                if exists|i: int| 0 <= i < gs.len() && gs[i].id == k {
                    let i = choose|i: int| 0 <= i < gs.len() && gs[i].id == k;
                    assert(i != idx);
                    assert(gs2[i] == gs[i]);
                }
                if exists|i: int| 0 <= i < gs2.len() && gs2[i].id == k {
                    let i = choose|i: int| 0 <= i < gs2.len() && gs2[i].id == k;
                    assert(i != idx);
                    assert(gs[i] == gs2[i]);
                }
            }
        }
    }
    assert forall|k: GroupId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_groups_to_map_lookup(gs, k);
        lemma_groups_to_map_lookup(gs2, k);
        if k == new_g.id {
            assert(gs2[idx].id == k);
            assert(gs[idx].id == k);
        } else {
            let i = choose|i: int| 0 <= i < gs2.len() && gs2[i].id == k;
            assert(i != idx);
            assert(gs[i] == gs2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_managed_persons_to_map_lookup(
    mps: Seq<ExecManagedPerson>,
    mp_id: ManagedPersonId,
)
    requires
        unique_managed_person_ids(mps),
    ensures
        managed_persons_to_map(mps).contains_key(mp_id)
            <==> (exists|i: int| 0 <= i < mps.len() && mps[i].id == mp_id),
        forall|i: int|
            0 <= i < mps.len() && mps[i].id == mp_id
                ==> managed_persons_to_map(mps).contains_key(mp_id)
                    && managed_persons_to_map(mps)[mp_id] == mps[i]@,
    decreases mps.len(),
{
    if mps.len() > 0 {
        let prefix = mps.drop_last();
        assert(unique_managed_person_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].id != prefix[j].id
            by {
                assert(prefix[i] == mps[i]);
                assert(prefix[j] == mps[j]);
            }
        }
        lemma_managed_persons_to_map_lookup(prefix, mp_id);
        let last_idx = mps.len() - 1;
        if mps[last_idx].id == mp_id {
            assert(0 <= last_idx < mps.len() && mps[last_idx].id == mp_id);
            assert forall|i: int| 0 <= i < mps.len() && mps[i].id == mp_id implies i == last_idx by {
                if i != last_idx {
                    assert(mps[i].id != mps[last_idx].id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < mps.len() && mps[i].id == mp_id {
                let i = choose|i: int| 0 <= i < mps.len() && mps[i].id == mp_id;
                assert(i < prefix.len());
                assert(prefix[i] == mps[i]);
            }
            if managed_persons_to_map(mps).contains_key(mp_id) {
                assert(managed_persons_to_map(prefix).contains_key(mp_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].id == mp_id;
                assert(mps[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_subgroups_to_map_lookup(sgs: Seq<ExecSubgroup>, sg_id: SubgroupId)
    requires
        unique_subgroup_ids(sgs),
    ensures
        subgroups_to_map(sgs).contains_key(sg_id)
            <==> (exists|i: int| 0 <= i < sgs.len() && sgs[i].id == sg_id),
        forall|i: int|
            0 <= i < sgs.len() && sgs[i].id == sg_id
                ==> subgroups_to_map(sgs).contains_key(sg_id)
                    && subgroups_to_map(sgs)[sg_id] == sgs[i]@,
    decreases sgs.len(),
{
    if sgs.len() > 0 {
        let prefix = sgs.drop_last();
        assert(unique_subgroup_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].id != prefix[j].id
            by {
                assert(prefix[i] == sgs[i]);
                assert(prefix[j] == sgs[j]);
            }
        }
        lemma_subgroups_to_map_lookup(prefix, sg_id);
        let last_idx = sgs.len() - 1;
        if sgs[last_idx].id == sg_id {
            assert(0 <= last_idx < sgs.len() && sgs[last_idx].id == sg_id);
            assert forall|i: int| 0 <= i < sgs.len() && sgs[i].id == sg_id implies i == last_idx by {
                if i != last_idx {
                    assert(sgs[i].id != sgs[last_idx].id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < sgs.len() && sgs[i].id == sg_id {
                let i = choose|i: int| 0 <= i < sgs.len() && sgs[i].id == sg_id;
                assert(i < prefix.len());
                assert(prefix[i] == sgs[i]);
            }
            if subgroups_to_map(sgs).contains_key(sg_id) {
                assert(subgroups_to_map(prefix).contains_key(sg_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].id == sg_id;
                assert(sgs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_subgroups_to_map_update(sgs: Seq<ExecSubgroup>, idx: int, new_sg: ExecSubgroup)
    requires
        unique_subgroup_ids(sgs),
        0 <= idx < sgs.len(),
        new_sg.id == sgs[idx].id,
    ensures
        unique_subgroup_ids(sgs.update(idx, new_sg)),
        subgroups_to_map(sgs.update(idx, new_sg))
            =~= subgroups_to_map(sgs).insert(new_sg.id, new_sg@),
{
    let sgs2 = sgs.update(idx, new_sg);
    assert(unique_subgroup_ids(sgs2)) by {
        assert forall|i: int, j: int|
            0 <= i < sgs2.len() && 0 <= j < sgs2.len() && i != j
            implies sgs2[i].id != sgs2[j].id
        by {
            assert(sgs2[i].id == sgs[i].id);
            assert(sgs2[j].id == sgs[j].id);
        }
    }
    let m1 = subgroups_to_map(sgs2);
    let m2 = subgroups_to_map(sgs).insert(new_sg.id, new_sg@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: SubgroupId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_subgroups_to_map_lookup(sgs, k);
            lemma_subgroups_to_map_lookup(sgs2, k);
            if k == new_sg.id {
                assert(sgs2[idx].id == k);
                assert(sgs[idx].id == k);
            } else {
                if exists|i: int| 0 <= i < sgs.len() && sgs[i].id == k {
                    let i = choose|i: int| 0 <= i < sgs.len() && sgs[i].id == k;
                    assert(i != idx);
                    assert(sgs2[i] == sgs[i]);
                }
                if exists|i: int| 0 <= i < sgs2.len() && sgs2[i].id == k {
                    let i = choose|i: int| 0 <= i < sgs2.len() && sgs2[i].id == k;
                    assert(i != idx);
                    assert(sgs[i] == sgs2[i]);
                }
            }
        }
    }
    assert forall|k: SubgroupId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_subgroups_to_map_lookup(sgs, k);
        lemma_subgroups_to_map_lookup(sgs2, k);
        if k == new_sg.id {
            assert(sgs2[idx].id == k);
            assert(sgs[idx].id == k);
        } else {
            let i = choose|i: int| 0 <= i < sgs2.len() && sgs2[i].id == k;
            assert(i != idx);
            assert(sgs[i] == sgs2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_presents_to_map_lookup(ps: Seq<ExecPresent>, p_id: PresentId)
    requires
        unique_present_ids(ps),
    ensures
        presents_to_map(ps).contains_key(p_id)
            <==> (exists|i: int| 0 <= i < ps.len() && ps[i].id == p_id),
        forall|i: int|
            0 <= i < ps.len() && ps[i].id == p_id
                ==> presents_to_map(ps).contains_key(p_id)
                    && presents_to_map(ps)[p_id] == ps[i]@,
    decreases ps.len(),
{
    if ps.len() > 0 {
        let prefix = ps.drop_last();
        assert(unique_present_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].id != prefix[j].id
            by {
                assert(prefix[i] == ps[i]);
                assert(prefix[j] == ps[j]);
            }
        }
        lemma_presents_to_map_lookup(prefix, p_id);
        let last_idx = ps.len() - 1;
        if ps[last_idx].id == p_id {
            assert(0 <= last_idx < ps.len() && ps[last_idx].id == p_id);
            assert forall|i: int| 0 <= i < ps.len() && ps[i].id == p_id implies i == last_idx by {
                if i != last_idx {
                    assert(ps[i].id != ps[last_idx].id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < ps.len() && ps[i].id == p_id {
                let i = choose|i: int| 0 <= i < ps.len() && ps[i].id == p_id;
                assert(i < prefix.len());
                assert(prefix[i] == ps[i]);
            }
            if presents_to_map(ps).contains_key(p_id) {
                assert(presents_to_map(prefix).contains_key(p_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].id == p_id;
                assert(ps[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_presents_to_map_update(ps: Seq<ExecPresent>, idx: int, new_p: ExecPresent)
    requires
        unique_present_ids(ps),
        0 <= idx < ps.len(),
        new_p.id == ps[idx].id,
    ensures
        unique_present_ids(ps.update(idx, new_p)),
        presents_to_map(ps.update(idx, new_p)) =~= presents_to_map(ps).insert(new_p.id, new_p@),
{
    let ps2 = ps.update(idx, new_p);
    assert(unique_present_ids(ps2)) by {
        assert forall|i: int, j: int|
            0 <= i < ps2.len() && 0 <= j < ps2.len() && i != j
            implies ps2[i].id != ps2[j].id
        by {
            assert(ps2[i].id == ps[i].id);
            assert(ps2[j].id == ps[j].id);
        }
    }
    let m1 = presents_to_map(ps2);
    let m2 = presents_to_map(ps).insert(new_p.id, new_p@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: PresentId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_presents_to_map_lookup(ps, k);
            lemma_presents_to_map_lookup(ps2, k);
            if k == new_p.id {
                assert(ps2[idx].id == k);
                assert(ps[idx].id == k);
            } else {
                if exists|i: int| 0 <= i < ps.len() && ps[i].id == k {
                    let i = choose|i: int| 0 <= i < ps.len() && ps[i].id == k;
                    assert(i != idx);
                    assert(ps2[i] == ps[i]);
                }
                if exists|i: int| 0 <= i < ps2.len() && ps2[i].id == k {
                    let i = choose|i: int| 0 <= i < ps2.len() && ps2[i].id == k;
                    assert(i != idx);
                    assert(ps[i] == ps2[i]);
                }
            }
        }
    }
    assert forall|k: PresentId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_presents_to_map_lookup(ps, k);
        lemma_presents_to_map_lookup(ps2, k);
        if k == new_p.id {
            assert(ps2[idx].id == k);
            assert(ps[idx].id == k);
        } else {
            let i = choose|i: int| 0 <= i < ps2.len() && ps2[i].id == k;
            assert(i != idx);
            assert(ps[i] == ps2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_presents_to_map_remove(ps: Seq<ExecPresent>, idx: int)
    requires
        unique_present_ids(ps),
        0 <= idx < ps.len(),
    ensures
        unique_present_ids(ps.remove(idx)),
        presents_to_map(ps.remove(idx)) =~= presents_to_map(ps).remove(ps[idx].id),
{
    let ps2 = ps.remove(idx);
    assert(unique_present_ids(ps2)) by {
        assert forall|i: int, j: int|
            0 <= i < ps2.len() && 0 <= j < ps2.len() && i != j
            implies ps2[i].id != ps2[j].id
        by {
            let oi = if i < idx { i } else { i + 1 };
            let oj = if j < idx { j } else { j + 1 };
            assert(ps2[i] == ps[oi]);
            assert(ps2[j] == ps[oj]);
            assert(oi != oj);
        }
    }
    let m1 = presents_to_map(ps2);
    let m2 = presents_to_map(ps).remove(ps[idx].id);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: PresentId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_presents_to_map_lookup(ps, k);
            lemma_presents_to_map_lookup(ps2, k);
            if k == ps[idx].id {
                assert forall|i: int| 0 <= i < ps2.len() implies ps2[i].id != k by {
                    let oi = if i < idx { i } else { i + 1 };
                    assert(ps2[i] == ps[oi]);
                    assert(oi != idx);
                }
            } else {
                if exists|i: int| 0 <= i < ps.len() && ps[i].id == k {
                    let oi = choose|i: int| 0 <= i < ps.len() && ps[i].id == k;
                    assert(oi != idx);
                    let ni = if oi < idx { oi } else { oi - 1 };
                    assert(0 <= ni < ps2.len() && ps2[ni] == ps[oi]);
                }
                if exists|i: int| 0 <= i < ps2.len() && ps2[i].id == k {
                    let ni = choose|i: int| 0 <= i < ps2.len() && ps2[i].id == k;
                    let oi = if ni < idx { ni } else { ni + 1 };
                    assert(0 <= oi < ps.len() && ps[oi] == ps2[ni]);
                }
            }
        }
    }
    assert forall|k: PresentId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_presents_to_map_lookup(ps, k);
        lemma_presents_to_map_lookup(ps2, k);
        let ni = choose|i: int| 0 <= i < ps2.len() && ps2[i].id == k;
        let oi = if ni < idx { ni } else { ni + 1 };
        assert(0 <= oi < ps.len() && ps[oi] == ps2[ni]);
        assert(oi != idx);
        assert(k != ps[idx].id);
    }
    assert(m1 =~= m2);
}

proof fn lemma_sg_budgets_to_map_lookup(es: Seq<ExecSubgroupBudgetEntry>, sg_id: SubgroupId)
    requires
        unique_sg_budget_ids(es),
    ensures
        subgroup_budgets_to_map(es).contains_key(sg_id)
            <==> (exists|i: int| 0 <= i < es.len() && es[i].subgroup_id == sg_id),
        forall|i: int|
            0 <= i < es.len() && es[i].subgroup_id == sg_id
                ==> subgroup_budgets_to_map(es).contains_key(sg_id)
                    && subgroup_budgets_to_map(es)[sg_id] == es[i].limit_cents as nat,
    decreases es.len(),
{
    if es.len() > 0 {
        let prefix = es.drop_last();
        assert(unique_sg_budget_ids(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].subgroup_id != prefix[j].subgroup_id
            by {
                assert(prefix[i] == es[i]);
                assert(prefix[j] == es[j]);
            }
        }
        lemma_sg_budgets_to_map_lookup(prefix, sg_id);
        let last_idx = es.len() - 1;
        if es[last_idx].subgroup_id == sg_id {
            assert(0 <= last_idx < es.len() && es[last_idx].subgroup_id == sg_id);
            assert forall|i: int|
                0 <= i < es.len() && es[i].subgroup_id == sg_id implies i == last_idx
            by {
                if i != last_idx {
                    assert(es[i].subgroup_id != es[last_idx].subgroup_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < es.len() && es[i].subgroup_id == sg_id {
                let i = choose|i: int| 0 <= i < es.len() && es[i].subgroup_id == sg_id;
                assert(i < prefix.len());
                assert(prefix[i] == es[i]);
            }
            if subgroup_budgets_to_map(es).contains_key(sg_id) {
                assert(subgroup_budgets_to_map(prefix).contains_key(sg_id));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].subgroup_id == sg_id;
                assert(es[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_sg_budgets_to_map_update(
    es: Seq<ExecSubgroupBudgetEntry>,
    idx: int,
    new_e: ExecSubgroupBudgetEntry,
)
    requires
        unique_sg_budget_ids(es),
        0 <= idx < es.len(),
        new_e.subgroup_id == es[idx].subgroup_id,
    ensures
        unique_sg_budget_ids(es.update(idx, new_e)),
        subgroup_budgets_to_map(es.update(idx, new_e))
            =~= subgroup_budgets_to_map(es).insert(new_e.subgroup_id, new_e.limit_cents as nat),
{
    let es2 = es.update(idx, new_e);
    assert(unique_sg_budget_ids(es2)) by {
        assert forall|i: int, j: int|
            0 <= i < es2.len() && 0 <= j < es2.len() && i != j
            implies es2[i].subgroup_id != es2[j].subgroup_id
        by {
            assert(es2[i].subgroup_id == es[i].subgroup_id);
            assert(es2[j].subgroup_id == es[j].subgroup_id);
        }
    }
    let m1 = subgroup_budgets_to_map(es2);
    let m2 = subgroup_budgets_to_map(es).insert(new_e.subgroup_id, new_e.limit_cents as nat);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: SubgroupId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_sg_budgets_to_map_lookup(es, k);
            lemma_sg_budgets_to_map_lookup(es2, k);
            if k == new_e.subgroup_id {
                assert(es2[idx].subgroup_id == k);
                assert(es[idx].subgroup_id == k);
            } else {
                if exists|i: int| 0 <= i < es.len() && es[i].subgroup_id == k {
                    let i = choose|i: int| 0 <= i < es.len() && es[i].subgroup_id == k;
                    assert(i != idx);
                    assert(es2[i] == es[i]);
                }
                if exists|i: int| 0 <= i < es2.len() && es2[i].subgroup_id == k {
                    let i = choose|i: int| 0 <= i < es2.len() && es2[i].subgroup_id == k;
                    assert(i != idx);
                    assert(es[i] == es2[i]);
                }
            }
        }
    }
    assert forall|k: SubgroupId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_sg_budgets_to_map_lookup(es, k);
        lemma_sg_budgets_to_map_lookup(es2, k);
        if k == new_e.subgroup_id {
            assert(es2[idx].subgroup_id == k);
            assert(es[idx].subgroup_id == k);
        } else {
            let i = choose|i: int| 0 <= i < es2.len() && es2[i].subgroup_id == k;
            assert(i != idx);
            assert(es[i] == es2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_budgets_to_map_lookup(bs: Seq<ExecBudgetRecord>, key: (GroupId, UserId))
    requires
        unique_budget_keys(bs),
    ensures
        budgets_to_map(bs).contains_key(key)
            <==> (exists|i: int| 0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == key),
        forall|i: int|
            0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == key
                ==> budgets_to_map(bs).contains_key(key) && budgets_to_map(bs)[key] == bs[i]@,
    decreases bs.len(),
{
    if bs.len() > 0 {
        let prefix = bs.drop_last();
        assert(unique_budget_keys(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies (prefix[i].group_id, prefix[i].owner)
                    != (prefix[j].group_id, prefix[j].owner)
            by {
                assert(prefix[i] == bs[i]);
                assert(prefix[j] == bs[j]);
            }
            assert forall|i: int| 0 <= i < prefix.len() implies
                unique_sg_budget_ids(#[trigger] prefix[i].subgroup_budgets@)
            by {
                assert(prefix[i] == bs[i]);
            }
        }
        lemma_budgets_to_map_lookup(prefix, key);
        let last_idx = bs.len() - 1;
        if (bs[last_idx].group_id, bs[last_idx].owner) == key {
            assert(0 <= last_idx < bs.len() && (bs[last_idx].group_id, bs[last_idx].owner) == key);
            assert forall|i: int|
                0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == key implies i == last_idx
            by {
                if i != last_idx {
                    assert((bs[i].group_id, bs[i].owner)
                        != (bs[last_idx].group_id, bs[last_idx].owner));
                }
            }
        } else {
            if exists|i: int| 0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == key {
                let i = choose|i: int| 0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == key;
                assert(i < prefix.len());
                assert(prefix[i] == bs[i]);
            }
            if budgets_to_map(bs).contains_key(key) {
                assert(budgets_to_map(prefix).contains_key(key));
                let i = choose|i: int|
                    0 <= i < prefix.len() && (prefix[i].group_id, prefix[i].owner) == key;
                assert(bs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_budgets_to_map_update(
    bs: Seq<ExecBudgetRecord>,
    idx: int,
    new_b: ExecBudgetRecord,
)
    requires
        unique_budget_keys(bs),
        0 <= idx < bs.len(),
        new_b.group_id == bs[idx].group_id,
        new_b.owner == bs[idx].owner,
        unique_sg_budget_ids(new_b.subgroup_budgets@),
    ensures
        unique_budget_keys(bs.update(idx, new_b)),
        budgets_to_map(bs.update(idx, new_b))
            =~= budgets_to_map(bs).insert((new_b.group_id, new_b.owner), new_b@),
{
    let bs2 = bs.update(idx, new_b);
    assert(unique_budget_keys(bs2)) by {
        assert forall|i: int, j: int|
            0 <= i < bs2.len() && 0 <= j < bs2.len() && i != j
            implies (bs2[i].group_id, bs2[i].owner) != (bs2[j].group_id, bs2[j].owner)
        by {
            assert((bs2[i].group_id, bs2[i].owner) == (bs[i].group_id, bs[i].owner));
            assert((bs2[j].group_id, bs2[j].owner) == (bs[j].group_id, bs[j].owner));
        }
        assert forall|i: int| 0 <= i < bs2.len() implies
            unique_sg_budget_ids(#[trigger] bs2[i].subgroup_budgets@)
        by {
            if i != idx {
                assert(bs2[i] == bs[i]);
            }
        }
    }
    let m1 = budgets_to_map(bs2);
    let m2 = budgets_to_map(bs).insert((new_b.group_id, new_b.owner), new_b@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: (GroupId, UserId)| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_budgets_to_map_lookup(bs, k);
            lemma_budgets_to_map_lookup(bs2, k);
            if k == (new_b.group_id, new_b.owner) {
                assert((bs2[idx].group_id, bs2[idx].owner) == k);
                assert((bs[idx].group_id, bs[idx].owner) == k);
            } else {
                if exists|i: int| 0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == k {
                    let i = choose|i: int|
                        0 <= i < bs.len() && (bs[i].group_id, bs[i].owner) == k;
                    assert(i != idx);
                    assert(bs2[i] == bs[i]);
                }
                if exists|i: int| 0 <= i < bs2.len() && (bs2[i].group_id, bs2[i].owner) == k {
                    let i = choose|i: int|
                        0 <= i < bs2.len() && (bs2[i].group_id, bs2[i].owner) == k;
                    assert(i != idx);
                    assert(bs[i] == bs2[i]);
                }
            }
        }
    }
    assert forall|k: (GroupId, UserId)| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_budgets_to_map_lookup(bs, k);
        lemma_budgets_to_map_lookup(bs2, k);
        if k == (new_b.group_id, new_b.owner) {
            assert((bs2[idx].group_id, bs2[idx].owner) == k);
            assert((bs[idx].group_id, bs[idx].owner) == k);
        } else {
            let i = choose|i: int| 0 <= i < bs2.len() && (bs2[i].group_id, bs2[i].owner) == k;
            assert(i != idx);
            assert(bs[i] == bs2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_seq_push_to_set<T>(s: Seq<T>, x: T)
    ensures
        s.push(x).to_set() =~= s.to_set().insert(x),
{
    assert forall|y: T| s.push(x).to_set().contains(y) == s.to_set().insert(x).contains(y) by {
        if s.push(x).to_set().contains(y) {
            let i = choose|i: int| 0 <= i < s.push(x).len() && s.push(x)[i] == y;
            if i < s.len() {
                assert(s[i] == y);
                assert(s.to_set().contains(y));
            } else {
                assert(y == x);
            }
        }
        if s.to_set().insert(x).contains(y) {
            if y == x {
                assert(s.push(x)[s.len() as int] == x);
            } else {
                assert(s.to_set().contains(y));
                let i = choose|i: int| 0 <= i < s.len() && s[i] == y;
                assert(s.push(x)[i] == y);
            }
        }
    }
}

proof fn lemma_unique_u64_to_set_len(v: Seq<u64>)
    requires
        unique_u64(v),
    ensures
        v.to_set().len() == v.len(),
    decreases v.len(),
{
    if v.len() == 0 {
        assert(v.to_set() =~= Set::<u64>::empty());
    } else {
        let prefix = v.drop_last();
        let last = v.last();
        assert(unique_u64(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i] != prefix[j]
            by {
                assert(prefix[i] == v[i]);
                assert(prefix[j] == v[j]);
            }
        }
        lemma_unique_u64_to_set_len(prefix);
        assert(prefix.push(last) =~= v);
        lemma_seq_push_to_set(prefix, last);
        assert(!prefix.to_set().contains(last)) by {
            if prefix.to_set().contains(last) {
                let j = choose|j: int| 0 <= j < prefix.len() && prefix[j] == last;
                assert(v[j] == v[v.len() - 1]);
                assert(j != v.len() - 1);
            }
        }
    }
}

proof fn lemma_groups_to_map_remove(gs: Seq<ExecGroup>, idx: int)
    requires
        unique_group_ids(gs),
        unique_group_members(gs),
        0 <= idx < gs.len(),
    ensures
        unique_group_ids(gs.remove(idx)),
        unique_group_members(gs.remove(idx)),
        groups_to_map(gs.remove(idx)) =~= groups_to_map(gs).remove(gs[idx].id),
{
    let gs2 = gs.remove(idx);
    assert(unique_group_ids(gs2)) by {
        assert forall|i: int, j: int|
            0 <= i < gs2.len() && 0 <= j < gs2.len() && i != j
            implies gs2[i].id != gs2[j].id
        by {
            let oi = if i < idx { i } else { i + 1 };
            let oj = if j < idx { j } else { j + 1 };
            assert(gs2[i] == gs[oi]);
            assert(gs2[j] == gs[oj]);
            assert(oi != oj);
        }
    }
    assert(unique_group_members(gs2)) by {
        assert forall|i: int| 0 <= i < gs2.len() implies unique_u64(#[trigger] gs2[i].members@) by {
            let oi = if i < idx { i } else { i + 1 };
            assert(gs2[i] == gs[oi]);
            assert(unique_u64(gs[oi].members@));
        }
    }
    let m1 = groups_to_map(gs2);
    let m2 = groups_to_map(gs).remove(gs[idx].id);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: GroupId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_groups_to_map_lookup(gs, k);
            lemma_groups_to_map_lookup(gs2, k);
            if k == gs[idx].id {
                assert forall|i: int| 0 <= i < gs2.len() implies gs2[i].id != k by {
                    let oi = if i < idx { i } else { i + 1 };
                    assert(gs2[i] == gs[oi]);
                    assert(oi != idx);
                }
            } else {
                if exists|i: int| 0 <= i < gs.len() && gs[i].id == k {
                    let oi = choose|i: int| 0 <= i < gs.len() && gs[i].id == k;
                    assert(oi != idx);
                    let ni = if oi < idx { oi } else { oi - 1 };
                    assert(0 <= ni < gs2.len() && gs2[ni] == gs[oi]);
                }
                if exists|i: int| 0 <= i < gs2.len() && gs2[i].id == k {
                    let ni = choose|i: int| 0 <= i < gs2.len() && gs2[i].id == k;
                    let oi = if ni < idx { ni } else { ni + 1 };
                    assert(0 <= oi < gs.len() && gs[oi] == gs2[ni]);
                }
            }
        }
    }
    assert forall|k: GroupId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_groups_to_map_lookup(gs, k);
        lemma_groups_to_map_lookup(gs2, k);
        let ni = choose|i: int| 0 <= i < gs2.len() && gs2[i].id == k;
        let oi = if ni < idx { ni } else { ni + 1 };
        assert(0 <= oi < gs.len() && gs[oi] == gs2[ni]);
        assert(oi != idx);
        assert(k != gs[idx].id);
    }
    assert(m1 =~= m2);
}

pub open spec fn mp_group_prefix_set(
    mps: Seq<ExecManagedPerson>,
    group_id: GroupId,
    n: int,
) -> Set<ManagedPersonId>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        let prev = mp_group_prefix_set(mps, group_id, n - 1);
        if mps[n - 1].group_id == group_id {
            prev.insert(mps[n - 1].id)
        } else {
            prev
        }
    }
}

proof fn lemma_mp_group_prefix_set_contains(
    mps: Seq<ExecManagedPerson>,
    group_id: GroupId,
    n: int,
    x: ManagedPersonId,
)
    requires
        0 <= n <= mps.len(),
    ensures
        mp_group_prefix_set(mps, group_id, n).contains(x)
            <==> (exists|j: int| 0 <= j < n && mps[j].id == x && mps[j].group_id == group_id),
    decreases n,
{
    if n > 0 {
        lemma_mp_group_prefix_set_contains(mps, group_id, n - 1, x);
    }
}

pub open spec fn sg_group_prefix_set(
    sgs: Seq<ExecSubgroup>,
    group_id: GroupId,
    n: int,
) -> Set<SubgroupId>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        let prev = sg_group_prefix_set(sgs, group_id, n - 1);
        if sgs[n - 1].group_id == group_id {
            prev.insert(sgs[n - 1].id)
        } else {
            prev
        }
    }
}

proof fn lemma_sg_group_prefix_set_contains(
    sgs: Seq<ExecSubgroup>,
    group_id: GroupId,
    n: int,
    x: SubgroupId,
)
    requires
        0 <= n <= sgs.len(),
    ensures
        sg_group_prefix_set(sgs, group_id, n).contains(x)
            <==> (exists|j: int| 0 <= j < n && sgs[j].id == x && sgs[j].group_id == group_id),
    decreases n,
{
    if n > 0 {
        lemma_sg_group_prefix_set_contains(sgs, group_id, n - 1, x);
    }
}

pub open spec fn present_group_prefix_set(
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    n: int,
) -> Set<PresentId>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        let prev = present_group_prefix_set(ps, group_id, n - 1);
        if ps[n - 1].group_id == group_id {
            prev.insert(ps[n - 1].id)
        } else {
            prev
        }
    }
}

proof fn lemma_present_group_prefix_set_contains(
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    n: int,
    x: PresentId,
)
    requires
        0 <= n <= ps.len(),
    ensures
        present_group_prefix_set(ps, group_id, n).contains(x)
            <==> (exists|j: int| 0 <= j < n && ps[j].id == x && ps[j].group_id == group_id),
    decreases n,
{
    if n > 0 {
        lemma_present_group_prefix_set_contains(ps, group_id, n - 1, x);
    }
}

pub open spec fn actor_claimed_prefix_set(
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    actor: UserId,
    n: int,
) -> Set<PresentId>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        let prev = actor_claimed_prefix_set(ps, group_id, actor, n - 1);
        if ps[n - 1].group_id == group_id && ps[n - 1].claimed_by == Some(actor) {
            prev.insert(ps[n - 1].id)
        } else {
            prev
        }
    }
}

proof fn lemma_actor_claimed_prefix_set_contains(
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    actor: UserId,
    n: int,
    x: PresentId,
)
    requires
        0 <= n <= ps.len(),
    ensures
        actor_claimed_prefix_set(ps, group_id, actor, n).contains(x)
            <==> (exists|j: int|
                0 <= j < n && ps[j].id == x && ps[j].group_id == group_id
                    && ps[j].claimed_by == Some(actor)),
    decreases n,
{
    if n > 0 {
        lemma_actor_claimed_prefix_set_contains(ps, group_id, actor, n - 1, x);
    }
}

pub open spec fn visible_other_claimed_prefix_set(
    s: SystemState,
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    actor: UserId,
    n: int,
) -> Set<PresentId>
    decreases n,
{
    if n <= 0 {
        Set::empty()
    } else {
        let prev = visible_other_claimed_prefix_set(s, ps, group_id, actor, n - 1);
        if ps[n - 1].group_id == group_id
            && !is_recipient(s, ps[n - 1]@, actor)
            && ps[n - 1].claimed_by.is_some()
            && ps[n - 1].claimed_by != Some(actor)
        {
            prev.insert(ps[n - 1].id)
        } else {
            prev
        }
    }
}

proof fn lemma_visible_other_claimed_prefix_set_contains(
    s: SystemState,
    ps: Seq<ExecPresent>,
    group_id: GroupId,
    actor: UserId,
    n: int,
    x: PresentId,
)
    requires
        0 <= n <= ps.len(),
    ensures
        visible_other_claimed_prefix_set(s, ps, group_id, actor, n).contains(x)
            <==> (exists|j: int|
                0 <= j < n && ps[j].id == x && ps[j].group_id == group_id
                    && !is_recipient(s, ps[j]@, actor) && ps[j].claimed_by.is_some()
                    && ps[j].claimed_by != Some(actor)),
    decreases n,
{
    if n > 0 {
        lemma_visible_other_claimed_prefix_set_contains(s, ps, group_id, actor, n - 1, x);
    }
}

/// Concrete executable state machine for the generalized gift-matching protocol.
pub struct ExecSystemState {
    pub groups: Vec<ExecGroup>,
    pub managed_persons: Vec<ExecManagedPerson>,
    pub subgroups: Vec<ExecSubgroup>,
    pub presents: Vec<ExecPresent>,
    pub budgets: Vec<ExecBudgetRecord>,
    pub mail_prefs: Vec<ExecMailPrefEntry>,
    pub consents: Vec<ExecConsentEntry>,
}

impl View for ExecSystemState {
    type V = SystemState;

    open spec fn view(&self) -> SystemState {
        SystemState {
            groups: groups_to_map(self.groups@),
            managed_persons: managed_persons_to_map(self.managed_persons@),
            subgroups: subgroups_to_map(self.subgroups@),
            presents: presents_to_map(self.presents@),
            budgets: budgets_to_map(self.budgets@),
            mail_prefs: mail_prefs_to_map(self.mail_prefs@),
            consents: consents_to_map(self.consents@),
        }
    }
}

impl ExecSystemState {
    /// Concrete representation invariant + abstract protocol invariant `wf(self@)`.
    pub open spec fn exec_wf(&self) -> bool {
        &&& unique_group_ids(self.groups@)
        &&& unique_group_members(self.groups@)
        &&& unique_managed_person_ids(self.managed_persons@)
        &&& unique_subgroup_ids(self.subgroups@)
        &&& unique_present_ids(self.presents@)
        &&& unique_budget_keys(self.budgets@)
        &&& unique_mail_pref_users(self.mail_prefs@)
        &&& unique_consent_users(self.consents@)
        &&& wf(self@)
    }

    /// Initializes an empty well-formed system state.
    pub fn new() -> (res: Self)
        ensures
            res.exec_wf(),
            res@ == init_state(),
    {
        let res = ExecSystemState {
            groups: Vec::new(),
            managed_persons: Vec::new(),
            subgroups: Vec::new(),
            presents: Vec::new(),
            budgets: Vec::new(),
            mail_prefs: Vec::new(),
            consents: Vec::new(),
        };
        proof {
            reveal(unique_consent_users);
            lemma_init_state_wf();
        }
        res
    }

    fn vec_contains_u64(v: &Vec<u64>, target: u64) -> (res: bool)
        ensures
            res == v@.to_set().contains(target),
    {
        let mut i: usize = 0;
        while i < v.len()
            invariant
                0 <= i <= v.len(),
                forall|j: int| 0 <= j < i ==> v@[j] != target,
            decreases v.len() - i,
        {
            if v[i] == target {
                assert(v@[i as int] == target);
                return true;
            }
            i += 1;
        }
        assert(!v@.to_set().contains(target)) by {
            if v@.to_set().contains(target) {
                let j = choose|j: int| 0 <= j < v@.len() && v@[j] == target;
                assert(v@[j] != target);
            }
        }
        false
    }

    fn find_group_idx(&self, group_id: GroupId) -> (res: Option<usize>)
        requires
            unique_group_ids(self.groups@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.groups@.len()
                    &&& self.groups@[idx as int].id == group_id
                    &&& self@.groups.contains_key(group_id)
                    &&& self@.groups[group_id] == self.groups@[idx as int]@
                }
                None => !self@.groups.contains_key(group_id),
            },
    {
        let mut i: usize = 0;
        while i < self.groups.len()
            invariant
                0 <= i <= self.groups.len(),
                unique_group_ids(self.groups@),
                forall|j: int| 0 <= j < i ==> self.groups@[j].id != group_id,
            decreases self.groups.len() - i,
        {
            if self.groups[i].id == group_id {
                proof {
                    lemma_groups_to_map_lookup(self.groups@, group_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_groups_to_map_lookup(self.groups@, group_id);
        }
        None
    }

    fn find_managed_person_idx(&self, mp_id: ManagedPersonId) -> (res: Option<usize>)
        requires
            unique_managed_person_ids(self.managed_persons@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.managed_persons@.len()
                    &&& self.managed_persons@[idx as int].id == mp_id
                    &&& self@.managed_persons.contains_key(mp_id)
                    &&& self@.managed_persons[mp_id] == self.managed_persons@[idx as int]@
                }
                None => !self@.managed_persons.contains_key(mp_id),
            },
    {
        let mut i: usize = 0;
        while i < self.managed_persons.len()
            invariant
                0 <= i <= self.managed_persons.len(),
                unique_managed_person_ids(self.managed_persons@),
                forall|j: int| 0 <= j < i ==> self.managed_persons@[j].id != mp_id,
            decreases self.managed_persons.len() - i,
        {
            if self.managed_persons[i].id == mp_id {
                proof {
                    lemma_managed_persons_to_map_lookup(self.managed_persons@, mp_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_managed_persons_to_map_lookup(self.managed_persons@, mp_id);
        }
        None
    }

    fn find_subgroup_idx(&self, sg_id: SubgroupId) -> (res: Option<usize>)
        requires
            unique_subgroup_ids(self.subgroups@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.subgroups@.len()
                    &&& self.subgroups@[idx as int].id == sg_id
                    &&& self@.subgroups.contains_key(sg_id)
                    &&& self@.subgroups[sg_id] == self.subgroups@[idx as int]@
                }
                None => !self@.subgroups.contains_key(sg_id),
            },
    {
        let mut i: usize = 0;
        while i < self.subgroups.len()
            invariant
                0 <= i <= self.subgroups.len(),
                unique_subgroup_ids(self.subgroups@),
                forall|j: int| 0 <= j < i ==> self.subgroups@[j].id != sg_id,
            decreases self.subgroups.len() - i,
        {
            if self.subgroups[i].id == sg_id {
                proof {
                    lemma_subgroups_to_map_lookup(self.subgroups@, sg_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_subgroups_to_map_lookup(self.subgroups@, sg_id);
        }
        None
    }

    fn find_present_idx(&self, present_id: PresentId) -> (res: Option<usize>)
        requires
            unique_present_ids(self.presents@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.presents@.len()
                    &&& self.presents@[idx as int].id == present_id
                    &&& self@.presents.contains_key(present_id)
                    &&& self@.presents[present_id] == self.presents@[idx as int]@
                }
                None => !self@.presents.contains_key(present_id),
            },
    {
        let mut i: usize = 0;
        while i < self.presents.len()
            invariant
                0 <= i <= self.presents.len(),
                unique_present_ids(self.presents@),
                forall|j: int| 0 <= j < i ==> self.presents@[j].id != present_id,
            decreases self.presents.len() - i,
        {
            if self.presents[i].id == present_id {
                proof {
                    lemma_presents_to_map_lookup(self.presents@, present_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_presents_to_map_lookup(self.presents@, present_id);
        }
        None
    }

    fn find_budget_idx(&self, group_id: GroupId, owner: UserId) -> (res: Option<usize>)
        requires
            unique_budget_keys(self.budgets@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.budgets@.len()
                    &&& self.budgets@[idx as int].group_id == group_id
                    &&& self.budgets@[idx as int].owner == owner
                    &&& self@.budgets.contains_key((group_id, owner))
                    &&& self@.budgets[(group_id, owner)] == self.budgets@[idx as int]@
                }
                None => !self@.budgets.contains_key((group_id, owner)),
            },
    {
        let mut i: usize = 0;
        while i < self.budgets.len()
            invariant
                0 <= i <= self.budgets.len(),
                unique_budget_keys(self.budgets@),
                forall|j: int|
                    0 <= j < i
                        ==> (self.budgets@[j].group_id, self.budgets@[j].owner)
                            != (group_id, owner),
            decreases self.budgets.len() - i,
        {
            if self.budgets[i].group_id == group_id && self.budgets[i].owner == owner {
                proof {
                    lemma_budgets_to_map_lookup(self.budgets@, (group_id, owner));
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_budgets_to_map_lookup(self.budgets@, (group_id, owner));
        }
        None
    }

    fn is_recipient_exec(&self, p: ExecPresent, actor: UserId) -> (res: bool)
        requires
            unique_subgroup_ids(self.subgroups@),
        ensures
            res == is_recipient(self@, p@, actor),
    {
        match p.target {
            RecipientTarget::AccountUser(u) => actor == u,
            RecipientTarget::ManagedPerson(_) => false,
            RecipientTarget::Subgroup(sg_id) => {
                match self.find_subgroup_idx(sg_id) {
                    Some(sg_idx) => {
                        Self::vec_contains_u64(&self.subgroups[sg_idx].account_members, actor)
                    }
                    None => false,
                }
            }
        }
    }

    fn can_manage_present_exec(&self, p: ExecPresent, actor: UserId) -> (res: bool)
        requires
            unique_group_ids(self.groups@),
            unique_subgroup_ids(self.subgroups@),
        ensures
            res == can_manage_present(self@, p@, actor),
    {
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return false,
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return false;
        }
        match p.target {
            RecipientTarget::AccountUser(u) => {
                actor == u || self.is_group_admin_exec(g_idx, actor)
            }
            RecipientTarget::ManagedPerson(_) => true,
            RecipientTarget::Subgroup(_) => {
                self.is_recipient_exec(p, actor)
                    || actor == p.created_by
                    || self.is_group_admin_exec(g_idx, actor)
            }
        }
    }

    fn valid_price_exec(price_cents: Option<u64>) -> (res: bool)
        ensures
            res == valid_price(opt_u64_to_nat(price_cents)),
    {
        match price_cents {
            Some(c) => c <= MAX_PRICE_CENTS,
            None => true,
        }
    }

    /// Executable checked projection matching generalized `project_present`.
    /// Statically guarantees recipient blindness for individual AND subgroup recipients,
    /// full group visibility for managed persons, and non-member isolation.
    pub fn project_present(
        &self,
        p_id: PresentId,
        viewer: UserId,
    ) -> (res: Option<ExecPresentView>)
        requires
            self.exec_wf(),
        ensures
            match res {
                Some(v) => {
                    &&& project_present(self@, p_id, viewer) == Some(v@)
                    &&& (self@.presents.contains_key(p_id)
                        && is_recipient(self@, self@.presents[p_id], viewer)
                        ==> (v.claimed_by.is_none() && !v.purchased))
                }
                None => project_present(self@, p_id, viewer).is_none(),
            },
    {
        let p_idx = match self.find_present_idx(p_id) {
            Some(idx) => idx,
            None => return None,
        };
        let p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return None,
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, viewer) {
            return None;
        }
        if self.is_recipient_exec(p, viewer) {
            Some(ExecPresentView {
                id: p.id,
                target: p.target,
                created_by: p.created_by,
                content_id: p.content_id,
                price_cents: p.price_cents,
                claimed_by: None,
                purchased: false,
            })
        } else {
            Some(ExecPresentView {
                id: p.id,
                target: p.target,
                created_by: p.created_by,
                content_id: p.content_id,
                price_cents: p.price_cents,
                claimed_by: p.claimed_by,
                purchased: p.purchased,
            })
        }
    }

    /// Executable checked `view_budget` with compile-time proof of privacy isolation.
    pub fn view_budget(
        &self,
        group_id: GroupId,
        owner: UserId,
        viewer: UserId,
    ) -> (res: Option<ExecBudgetRecord>)
        requires
            self.exec_wf(),
        ensures
            match res {
                Some(b) => {
                    &&& viewer == owner
                    &&& view_budget(self@, group_id, owner, viewer) == Some(b@)
                }
                None => view_budget(self@, group_id, owner, viewer).is_none(),
            },
    {
        if viewer != owner {
            return None;
        }
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return None,
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, owner) {
            return None;
        }
        match self.find_budget_idx(group_id, owner) {
            Some(b_idx) => Some(self.budgets[b_idx].clone()),
            None => None,
        }
    }

    /// Executable checked `create_group`.
    pub fn create_group(
        &mut self,
        group_id: GroupId,
        creator: UserId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == create_group(old(self)@, group_id, creator),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == create_group(old(self)@, group_id, creator)
                }
            },
    {
        if self.find_group_idx(group_id).is_some() {
            return Err(ProtocolError::GroupAlreadyExists);
        }
        let mut members: Vec<UserId> = Vec::new();
        members.push(creator);
        let mut admins: Vec<UserId> = Vec::new();
        admins.push(creator);
        let admin_reveal_own_claims: Vec<UserId> = Vec::new();
        let new_group = ExecGroup {
            id: group_id,
            created_by: creator,
            members,
            admins,
            admin_reveal_own_claims,
        };
        let ghost old_gs = self.groups@;
        self.groups.push(new_group);
        proof {
            lemma_seq_push_to_set(Seq::<UserId>::empty(), creator);
            assert(Seq::<UserId>::empty().to_set() =~= Set::<UserId>::empty());
            assert(self.groups@.last().members@ =~= Seq::<UserId>::empty().push(creator));
            assert(self.groups@.last().admins@ =~= Seq::<UserId>::empty().push(creator));
            assert(self.groups@.last().admin_reveal_own_claims@ =~= Seq::<UserId>::empty());
            assert(self.groups@.drop_last() =~= old_gs);
            assert(self.groups@.last()@ == Group {
                id: group_id,
                created_by: creator,
                members: Set::empty().insert(creator),
                admins: Set::empty().insert(creator),
                admin_reveal_own_claims: Set::empty(),
            });
            assert(unique_group_ids(self.groups@)) by {
                assert forall|i: int, j: int|
                    0 <= i < self.groups@.len() && 0 <= j < self.groups@.len() && i != j
                    implies self.groups@[i].id != self.groups@[j].id
                by {
                    if i < old_gs.len() && j < old_gs.len() {
                        assert(old_gs[i].id != old_gs[j].id);
                    } else if i < old_gs.len() {
                        lemma_groups_to_map_lookup(old_gs, group_id);
                        assert(old_gs[i].id != group_id);
                    } else {
                        lemma_groups_to_map_lookup(old_gs, group_id);
                        assert(old_gs[j].id != group_id);
                    }
                }
            }
            assert(unique_group_members(self.groups@)) by {
                assert forall|i: int| 0 <= i < self.groups@.len()
                    implies unique_u64(#[trigger] self.groups@[i].members@)
                by {
                    if i < old_gs.len() {
                        assert(self.groups@[i] == old_gs[i]);
                    } else {
                        assert(self.groups@[i].members@.len() == 1);
                    }
                }
            }
            assert(self@ == create_group(old(self)@, group_id, creator).unwrap());
            lemma_create_group_preserves_wf(old(self)@, group_id, creator);
        }
        Ok(())
    }

    /// Executable checked `join_group`.
    pub fn join_group(
        &mut self,
        group_id: GroupId,
        user: UserId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == join_group(old(self)@, group_id, user),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == join_group(old(self)@, group_id, user)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if Self::vec_contains_u64(&self.groups[g_idx].members, user) {
            proof {
                let old_g = self@.groups[group_id];
                assert(old_g.members.contains(user));
                assert(old_g.members.insert(user) =~= old_g.members);
                assert(self@.groups =~= join_group(old(self)@, group_id, user).unwrap().groups);
                assert(self@ == join_group(old(self)@, group_id, user).unwrap());
            }
            return Ok(());
        }
        let ghost old_gs = self.groups@;
        let ghost old_members = self.groups@[g_idx as int].members@;
        let mut g = self.groups[g_idx].clone();
        g.members.push(user);
        self.groups.set(g_idx, g);
        proof {
            lemma_seq_push_to_set(old_members, user);
            lemma_groups_to_map_update(old_gs, g_idx as int, self.groups@[g_idx as int]);
            assert(unique_group_members(self.groups@)) by {
                assert forall|i: int| 0 <= i < self.groups@.len()
                    implies unique_u64(#[trigger] self.groups@[i].members@)
                by {
                    if i != g_idx as int {
                        assert(self.groups@[i] == old_gs[i]);
                    } else {
                        let nm = self.groups@[g_idx as int].members@;
                        assert(nm =~= old_members.push(user));
                        assert(unique_u64(old_members));
                        assert(!old_members.to_set().contains(user));
                        assert forall|a: int, b: int|
                            0 <= a < nm.len() && 0 <= b < nm.len() && a != b
                            implies nm[a] != nm[b]
                        by {
                            if a < old_members.len() && b < old_members.len() {
                                assert(nm[a] == old_members[a]);
                                assert(nm[b] == old_members[b]);
                            } else if a < old_members.len() {
                                assert(nm[a] == old_members[a]);
                                assert(old_members.to_set().contains(old_members[a]));
                                assert(nm[b] == user);
                            } else {
                                assert(nm[b] == old_members[b]);
                                assert(old_members.to_set().contains(old_members[b]));
                                assert(nm[a] == user);
                            }
                        }
                    }
                }
            }
            assert(self@.groups =~= join_group(old(self)@, group_id, user).unwrap().groups);
            assert(self@ == join_group(old(self)@, group_id, user).unwrap());
            lemma_join_group_preserves_wf(old(self)@, group_id, user);
        }
        Ok(())
    }

    /// Executable checked `create_managed_person` with COPPA / GDPR Art. 8 enforcement.
    pub fn create_managed_person(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        has_email: bool,
        parental_consent_attested: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == create_managed_person(
                        old(self)@,
                        actor,
                        group_id,
                        mp_id,
                        is_minor,
                        has_email,
                        parental_consent_attested,
                    )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == create_managed_person(
                        old(self)@,
                        actor,
                        group_id,
                        mp_id,
                        is_minor,
                        has_email,
                        parental_consent_attested,
                    )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.find_managed_person_idx(mp_id).is_some() {
            return Err(ProtocolError::ManagedPersonAlreadyExists);
        }
        if let Err(e) = exec_check_coppa_minor(is_minor, has_email, parental_consent_attested) {
            return Err(e);
        }
        let mp = ExecManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
            is_minor,
            has_email,
            parental_consent_attested,
        };
        let ghost old_mps = self.managed_persons@;
        self.managed_persons.push(mp);
        proof {
            assert(self.managed_persons@.drop_last() =~= old_mps);
            assert(unique_managed_person_ids(self.managed_persons@)) by {
                assert forall|i: int, j: int|
                    0 <= i < self.managed_persons@.len()
                        && 0 <= j < self.managed_persons@.len()
                        && i != j
                    implies self.managed_persons@[i].id != self.managed_persons@[j].id
                by {
                    if i < old_mps.len() && j < old_mps.len() {
                        assert(old_mps[i].id != old_mps[j].id);
                    } else if i < old_mps.len() {
                        lemma_managed_persons_to_map_lookup(old_mps, mp_id);
                        assert(old_mps[i].id != mp_id);
                    } else {
                        lemma_managed_persons_to_map_lookup(old_mps, mp_id);
                        assert(old_mps[j].id != mp_id);
                    }
                }
            }
            assert(self@ == create_managed_person(
                old(self)@,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ).unwrap());
            lemma_create_managed_person_preserves_wf(
                old(self)@,
                actor,
                group_id,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            );
        }
        Ok(())
    }

    /// Executable checked `update_managed_person` with COPPA / GDPR Art. 8 enforcement.
    pub fn update_managed_person(
        &mut self,
        actor: UserId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        has_email: bool,
        parental_consent_attested: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == update_managed_person(
                        old(self)@,
                        actor,
                        mp_id,
                        is_minor,
                        has_email,
                        parental_consent_attested,
                    )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == update_managed_person(
                        old(self)@,
                        actor,
                        mp_id,
                        is_minor,
                        has_email,
                        parental_consent_attested,
                    )
                }
            },
    {
        let mp_idx = match self.find_managed_person_idx(mp_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::ManagedPersonNotFound),
        };
        let old_mp = self.managed_persons[mp_idx];
        let g_idx = match self.find_group_idx(old_mp.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if let Err(e) = exec_check_coppa_minor(is_minor, has_email, parental_consent_attested) {
            return Err(e);
        }
        let new_mp = ExecManagedPerson {
            id: old_mp.id,
            group_id: old_mp.group_id,
            created_by: old_mp.created_by,
            is_minor,
            has_email,
            parental_consent_attested,
        };
        let ghost old_mps = self.managed_persons@;
        self.managed_persons.set(mp_idx, new_mp);
        proof {
            lemma_managed_persons_to_map_update(old_mps, mp_idx as int, new_mp);
            assert(self@ == update_managed_person(
                old(self)@,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            ).unwrap());
            lemma_update_managed_person_preserves_wf(
                old(self)@,
                actor,
                mp_id,
                is_minor,
                has_email,
                parental_consent_attested,
            );
        }
        Ok(())
    }

    /// Executable checked `create_subgroup`.
    pub fn create_subgroup(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        sg_id: SubgroupId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == create_subgroup(old(self)@, actor, group_id, sg_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == create_subgroup(old(self)@, actor, group_id, sg_id)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.find_subgroup_idx(sg_id).is_some() {
            return Err(ProtocolError::SubgroupAlreadyExists);
        }
        let sg = ExecSubgroup {
            id: sg_id,
            group_id,
            account_members: Vec::new(),
            managed_members: Vec::new(),
        };
        let ghost old_sgs = self.subgroups@;
        self.subgroups.push(sg);
        proof {
            assert(Seq::<UserId>::empty().to_set() =~= Set::<UserId>::empty());
            assert(Seq::<ManagedPersonId>::empty().to_set() =~= Set::<ManagedPersonId>::empty());
            assert(self.subgroups@.drop_last() =~= old_sgs);
            assert(self.subgroups@.last()@ == Subgroup {
                id: sg_id,
                group_id,
                account_members: Set::empty(),
                managed_members: Set::empty(),
            });
            assert(unique_subgroup_ids(self.subgroups@)) by {
                assert forall|i: int, j: int|
                    0 <= i < self.subgroups@.len() && 0 <= j < self.subgroups@.len() && i != j
                    implies self.subgroups@[i].id != self.subgroups@[j].id
                by {
                    if i < old_sgs.len() && j < old_sgs.len() {
                        assert(old_sgs[i].id != old_sgs[j].id);
                    } else if i < old_sgs.len() {
                        lemma_subgroups_to_map_lookup(old_sgs, sg_id);
                        assert(old_sgs[i].id != sg_id);
                    } else {
                        lemma_subgroups_to_map_lookup(old_sgs, sg_id);
                        assert(old_sgs[j].id != sg_id);
                    }
                }
            }
            assert(self@ == create_subgroup(old(self)@, actor, group_id, sg_id).unwrap());
            lemma_create_subgroup_preserves_wf(old(self)@, actor, group_id, sg_id);
        }
        Ok(())
    }

    fn user_in_other_subgroup(
        &self,
        group_id: GroupId,
        sg_id: SubgroupId,
        user: UserId,
    ) -> (res: bool)
        requires
            unique_subgroup_ids(self.subgroups@),
        ensures
            res == (exists|other_sg: SubgroupId|
                #[trigger] self@.subgroups.contains_key(other_sg)
                    && other_sg != sg_id
                    && self@.subgroups[other_sg].group_id == group_id
                    && self@.subgroups[other_sg].account_members.contains(user)),
    {
        let mut i: usize = 0;
        while i < self.subgroups.len()
            invariant
                0 <= i <= self.subgroups.len(),
                unique_subgroup_ids(self.subgroups@),
                forall|j: int|
                    0 <= j < i
                        ==> !(self.subgroups@[j].id != sg_id
                            && self.subgroups@[j].group_id == group_id
                            && self.subgroups@[j]@.account_members.contains(user)),
            decreases self.subgroups.len() - i,
        {
            if self.subgroups[i].id != sg_id
                && self.subgroups[i].group_id == group_id
                && Self::vec_contains_u64(&self.subgroups[i].account_members, user)
            {
                proof {
                    let other_sg = self.subgroups@[i as int].id;
                    lemma_subgroups_to_map_lookup(self.subgroups@, other_sg);
                    assert(self@.subgroups.contains_key(other_sg)
                        && other_sg != sg_id
                        && self@.subgroups[other_sg].group_id == group_id
                        && self@.subgroups[other_sg].account_members.contains(user));
                }
                return true;
            }
            i += 1;
        }
        proof {
            if exists|other_sg: SubgroupId|
                #[trigger] self@.subgroups.contains_key(other_sg)
                    && other_sg != sg_id
                    && self@.subgroups[other_sg].group_id == group_id
                    && self@.subgroups[other_sg].account_members.contains(user)
            {
                let other_sg = choose|other_sg: SubgroupId|
                    self@.subgroups.contains_key(other_sg)
                        && other_sg != sg_id
                        && self@.subgroups[other_sg].group_id == group_id
                        && self@.subgroups[other_sg].account_members.contains(user);
                lemma_subgroups_to_map_lookup(self.subgroups@, other_sg);
                let j = choose|j: int|
                    0 <= j < self.subgroups@.len() && self.subgroups@[j].id == other_sg;
                assert(self.subgroups@[j]@ == self@.subgroups[other_sg]);
            }
        }
        false
    }

    fn has_active_claim_on_subgroup_exec(
        &self,
        user: UserId,
        sg_id: SubgroupId,
    ) -> (res: bool)
        requires
            unique_present_ids(self.presents@),
        ensures
            res == has_active_claim_on_subgroup(self@, user, sg_id),
    {
        let mut p_i: usize = 0;
        while p_i < self.presents.len()
            invariant
                0 <= p_i <= self.presents.len(),
                unique_present_ids(self.presents@),
                forall|j: int|
                    0 <= j < p_i
                        ==> !(self.presents@[j].target == RecipientTarget::Subgroup(sg_id)
                            && self.presents@[j].claimed_by == Some(user)),
            decreases self.presents.len() - p_i,
        {
            let target_matches = match self.presents[p_i].target {
                RecipientTarget::Subgroup(t_sg) => t_sg == sg_id,
                _ => false,
            };
            let claimed_by_user = match self.presents[p_i].claimed_by {
                Some(b) => b == user,
                None => false,
            };
            if target_matches && claimed_by_user {
                proof {
                    let pid = self.presents@[p_i as int].id;
                    lemma_presents_to_map_lookup(self.presents@, pid);
                    assert(self@.presents.contains_key(pid)
                        && self@.presents[pid].target == RecipientTarget::Subgroup(sg_id)
                        && self@.presents[pid].claimed_by == Some(user));
                }
                return true;
            }
            p_i += 1;
        }
        proof {
            if has_active_claim_on_subgroup(self@, user, sg_id) {
                let pid = choose|pid: PresentId|
                    self@.presents.contains_key(pid)
                        && self@.presents[pid].target == RecipientTarget::Subgroup(sg_id)
                        && self@.presents[pid].claimed_by == Some(user);
                lemma_presents_to_map_lookup(self.presents@, pid);
                let j = choose|j: int|
                    0 <= j < self.presents@.len() && self.presents@[j].id == pid;
                assert(self.presents@[j]@ == self@.presents[pid]);
            }
        }
        false
    }

    fn managed_person_in_other_subgroup(
        &self,
        sg_id: SubgroupId,
        mp_id: ManagedPersonId,
    ) -> (res: bool)
        requires
            unique_subgroup_ids(self.subgroups@),
        ensures
            res == (exists|other_sg: SubgroupId|
                #[trigger] self@.subgroups.contains_key(other_sg)
                    && other_sg != sg_id
                    && self@.subgroups[other_sg].managed_members.contains(mp_id)),
    {
        let mut i: usize = 0;
        while i < self.subgroups.len()
            invariant
                0 <= i <= self.subgroups.len(),
                unique_subgroup_ids(self.subgroups@),
                forall|j: int|
                    0 <= j < i
                        ==> !(self.subgroups@[j].id != sg_id
                            && self.subgroups@[j]@.managed_members.contains(mp_id)),
            decreases self.subgroups.len() - i,
        {
            if self.subgroups[i].id != sg_id
                && Self::vec_contains_u64(&self.subgroups[i].managed_members, mp_id)
            {
                proof {
                    let other_sg = self.subgroups@[i as int].id;
                    lemma_subgroups_to_map_lookup(self.subgroups@, other_sg);
                    assert(self@.subgroups.contains_key(other_sg)
                        && other_sg != sg_id
                        && self@.subgroups[other_sg].managed_members.contains(mp_id));
                }
                return true;
            }
            i += 1;
        }
        proof {
            if exists|other_sg: SubgroupId|
                #[trigger] self@.subgroups.contains_key(other_sg)
                    && other_sg != sg_id
                    && self@.subgroups[other_sg].managed_members.contains(mp_id)
            {
                let other_sg = choose|other_sg: SubgroupId|
                    self@.subgroups.contains_key(other_sg)
                        && other_sg != sg_id
                        && self@.subgroups[other_sg].managed_members.contains(mp_id);
                lemma_subgroups_to_map_lookup(self.subgroups@, other_sg);
                let j = choose|j: int|
                    0 <= j < self.subgroups@.len() && self.subgroups@[j].id == other_sg;
                assert(self.subgroups@[j]@ == self@.subgroups[other_sg]);
            }
        }
        false
    }

    fn find_sg_budget_idx(
        es: &Vec<ExecSubgroupBudgetEntry>,
        sg_id: SubgroupId,
    ) -> (res: Option<usize>)
        requires
            unique_sg_budget_ids(es@),
        ensures
            match res {
                Some(idx) => (idx as int) < es@.len() && es@[idx as int].subgroup_id == sg_id,
                None => forall|j: int| 0 <= j < es@.len() ==> es@[j].subgroup_id != sg_id,
            },
    {
        let mut i: usize = 0;
        while i < es.len()
            invariant
                0 <= i <= es.len(),
                unique_sg_budget_ids(es@),
                forall|j: int| 0 <= j < i ==> es@[j].subgroup_id != sg_id,
            decreases es.len() - i,
        {
            if es[i].subgroup_id == sg_id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Executable checked `assign_member_to_subgroup`.
    /// Enforces exclusive subgroup partition and rejects active-claim conflicts.
    pub fn assign_member_to_subgroup(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        sg_id: SubgroupId,
        user: UserId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        let sg_idx = match self.find_subgroup_idx(sg_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::SubgroupNotFound),
        };
        if self.subgroups[sg_idx].group_id != group_id {
            return Err(ProtocolError::SubgroupWrongGroup);
        }
        if !Self::vec_contains_u64(&self.groups[g_idx].members, user) {
            return Err(ProtocolError::TargetNotInGroup);
        }
        // Oracle-resistance guard: reject subgroup members attempting to assign another
        // user into their own subgroup BEFORE inspecting active claims.
        if actor != user && Self::vec_contains_u64(&self.subgroups[sg_idx].account_members, actor) {
            return Err(ProtocolError::SelfActionForbidden);
        }
        if self.user_in_other_subgroup(group_id, sg_id, user) {
            return Err(ProtocolError::MemberAlreadyInSubgroup);
        }
        if self.has_active_claim_on_subgroup_exec(user, sg_id) {
            return Err(ProtocolError::ActiveClaimConflict);
        }
        if Self::vec_contains_u64(&self.subgroups[sg_idx].account_members, user) {
            proof {
                let old_sg = self@.subgroups[sg_id];
                assert(old_sg.account_members.insert(user) =~= old_sg.account_members);
                assert(self@.subgroups
                    =~= assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user)
                        .unwrap()
                        .subgroups);
                assert(self@
                    == assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user)
                        .unwrap());
            }
            return Ok(());
        }
        let ghost old_sgs = self.subgroups@;
        let ghost old_acct = self.subgroups@[sg_idx as int].account_members@;
        let mut sg = self.subgroups[sg_idx].clone();
        sg.account_members.push(user);
        self.subgroups.set(sg_idx, sg);
        proof {
            lemma_seq_push_to_set(old_acct, user);
            lemma_subgroups_to_map_update(old_sgs, sg_idx as int, self.subgroups@[sg_idx as int]);
            assert(self@.subgroups
                =~= assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user)
                    .unwrap()
                    .subgroups);
            assert(self@
                == assign_member_to_subgroup(old(self)@, actor, group_id, sg_id, user).unwrap());
            lemma_subgroup_assignment_preserves_wf(old(self)@, actor, group_id, sg_id, user);
        }
        Ok(())
    }

    /// Executable checked `assign_managed_person_to_subgroup`.
    pub fn assign_managed_person_to_subgroup(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        sg_id: SubgroupId,
        mp_id: ManagedPersonId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == assign_managed_person_to_subgroup(
                            old(self)@,
                            actor,
                            group_id,
                            sg_id,
                            mp_id,
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == assign_managed_person_to_subgroup(
                            old(self)@,
                            actor,
                            group_id,
                            sg_id,
                            mp_id,
                        )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        let sg_idx = match self.find_subgroup_idx(sg_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::SubgroupNotFound),
        };
        if self.subgroups[sg_idx].group_id != group_id {
            return Err(ProtocolError::SubgroupWrongGroup);
        }
        let mp_idx = match self.find_managed_person_idx(mp_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::ManagedPersonNotFound),
        };
        if self.managed_persons[mp_idx].group_id != group_id {
            return Err(ProtocolError::TargetNotInGroup);
        }
        if self.managed_person_in_other_subgroup(sg_id, mp_id) {
            return Err(ProtocolError::ManagedPersonAlreadyInSubgroup);
        }
        if Self::vec_contains_u64(&self.subgroups[sg_idx].managed_members, mp_id) {
            proof {
                let old_sg = self@.subgroups[sg_id];
                assert(old_sg.managed_members.insert(mp_id) =~= old_sg.managed_members);
                assert(self@.subgroups
                    =~= assign_managed_person_to_subgroup(old(self)@, actor, group_id, sg_id, mp_id)
                        .unwrap()
                        .subgroups);
                assert(self@
                    == assign_managed_person_to_subgroup(old(self)@, actor, group_id, sg_id, mp_id)
                        .unwrap());
            }
            return Ok(());
        }
        let ghost old_sgs = self.subgroups@;
        let ghost old_mps = self.subgroups@[sg_idx as int].managed_members@;
        let mut sg = self.subgroups[sg_idx].clone();
        sg.managed_members.push(mp_id);
        self.subgroups.set(sg_idx, sg);
        proof {
            lemma_seq_push_to_set(old_mps, mp_id);
            lemma_subgroups_to_map_update(old_sgs, sg_idx as int, self.subgroups@[sg_idx as int]);
            assert(self@.subgroups
                =~= assign_managed_person_to_subgroup(old(self)@, actor, group_id, sg_id, mp_id)
                    .unwrap()
                    .subgroups);
            assert(self@
                == assign_managed_person_to_subgroup(old(self)@, actor, group_id, sg_id, mp_id)
                    .unwrap());
            lemma_assign_managed_person_preserves_wf(old(self)@, actor, group_id, sg_id, mp_id);
        }
        Ok(())
    }

    /// Executable checked `add_present` supporting all 3 `RecipientTarget` kinds & price bounds.
    pub fn add_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        group_id: GroupId,
        target: RecipientTarget,
        content_id: ContentId,
        price_cents: Option<u64>,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == add_present(
                            old(self)@,
                            actor,
                            present_id,
                            group_id,
                            target,
                            content_id,
                            opt_u64_to_nat(price_cents),
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == add_present(
                            old(self)@,
                            actor,
                            present_id,
                            group_id,
                            target,
                            content_id,
                            opt_u64_to_nat(price_cents),
                        )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.find_present_idx(present_id).is_some() {
            return Err(ProtocolError::PresentAlreadyExists);
        }
        if !Self::valid_price_exec(price_cents) {
            return Err(ProtocolError::PriceExceedsMax);
        }
        match target {
            RecipientTarget::AccountUser(u) => {
                if actor != u {
                    return Err(ProtocolError::NotRecipient);
                }
            }
            RecipientTarget::ManagedPerson(mp_id) => {
                let mp_idx = match self.find_managed_person_idx(mp_id) {
                    Some(idx) => idx,
                    None => return Err(ProtocolError::TargetNotInGroup),
                };
                if self.managed_persons[mp_idx].group_id != group_id {
                    return Err(ProtocolError::TargetNotInGroup);
                }
            }
            RecipientTarget::Subgroup(sg_id) => {
                let sg_idx = match self.find_subgroup_idx(sg_id) {
                    Some(idx) => idx,
                    None => return Err(ProtocolError::TargetNotInGroup),
                };
                if self.subgroups[sg_idx].group_id != group_id {
                    return Err(ProtocolError::TargetNotInGroup);
                }
            }
        }
        let new_present = ExecPresent {
            id: present_id,
            group_id,
            target,
            created_by: actor,
            content_id,
            price_cents,
            claimed_by: None,
            purchased: false,
        };
        let ghost old_ps = self.presents@;
        self.presents.push(new_present);
        proof {
            assert(self.presents@.drop_last() =~= old_ps);
            assert(unique_present_ids(self.presents@)) by {
                assert forall|i: int, j: int|
                    0 <= i < self.presents@.len() && 0 <= j < self.presents@.len() && i != j
                    implies self.presents@[i].id != self.presents@[j].id
                by {
                    if i < old_ps.len() && j < old_ps.len() {
                        assert(old_ps[i].id != old_ps[j].id);
                    } else if i < old_ps.len() {
                        lemma_presents_to_map_lookup(old_ps, present_id);
                        assert(old_ps[i].id != present_id);
                    } else {
                        lemma_presents_to_map_lookup(old_ps, present_id);
                        assert(old_ps[j].id != present_id);
                    }
                }
            }
            assert(self@
                == add_present(
                    old(self)@,
                    actor,
                    present_id,
                    group_id,
                    target,
                    content_id,
                    opt_u64_to_nat(price_cents),
                ).unwrap());
            lemma_add_present_preserves_wf(
                old(self)@,
                actor,
                present_id,
                group_id,
                target,
                content_id,
                opt_u64_to_nat(price_cents),
            );
        }
        Ok(())
    }

    /// Executable checked `edit_present`.
    pub fn edit_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        new_content_id: ContentId,
        new_price_cents: Option<u64>,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == edit_present(
                            old(self)@,
                            actor,
                            present_id,
                            new_content_id,
                            opt_u64_to_nat(new_price_cents),
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == edit_present(
                            old(self)@,
                            actor,
                            present_id,
                            new_content_id,
                            opt_u64_to_nat(new_price_cents),
                        )
                }
            },
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::PresentNotFound),
        };
        let mut p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.can_manage_present_exec(p, actor) {
            return Err(ProtocolError::NotRecipient);
        }
        if !Self::valid_price_exec(new_price_cents) {
            return Err(ProtocolError::PriceExceedsMax);
        }
        let ghost old_ps = self.presents@;
        p.content_id = new_content_id;
        p.price_cents = new_price_cents;
        self.presents.set(p_idx, p);
        proof {
            lemma_presents_to_map_update(old_ps, p_idx as int, p);
            assert(self@.presents
                =~= edit_present(
                    old(self)@,
                    actor,
                    present_id,
                    new_content_id,
                    opt_u64_to_nat(new_price_cents),
                ).unwrap().presents);
            assert(self@
                == edit_present(
                    old(self)@,
                    actor,
                    present_id,
                    new_content_id,
                    opt_u64_to_nat(new_price_cents),
                ).unwrap());
            lemma_edit_present_preserves_wf(
                old(self)@,
                actor,
                present_id,
                new_content_id,
                opt_u64_to_nat(new_price_cents),
            );
        }
        Ok(())
    }

    /// Executable checked `remove_present`.
    pub fn remove_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == remove_present(old(self)@, actor, present_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == remove_present(old(self)@, actor, present_id)
                }
            },
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::PresentNotFound),
        };
        let p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.can_manage_present_exec(p, actor) {
            return Err(ProtocolError::NotRecipient);
        }
        let ghost old_ps = self.presents@;
        let _removed = self.presents.remove(p_idx);
        proof {
            lemma_presents_to_map_remove(old_ps, p_idx as int);
            assert(self@.presents
                =~= remove_present(old(self)@, actor, present_id).unwrap().presents);
            assert(self@ == remove_present(old(self)@, actor, present_id).unwrap());
            lemma_remove_present_preserves_wf(old(self)@, actor, present_id);
        }
        Ok(())
    }

    /// Executable checked `claim_present`.
    pub fn claim_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == claim_present(old(self)@, actor, present_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == claim_present(old(self)@, actor, present_id)
                }
            },
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::PresentNotFound),
        };
        let mut p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.is_recipient_exec(p, actor) {
            return Err(ProtocolError::SelfActionForbidden);
        }
        if p.claimed_by.is_some() {
            return Err(ProtocolError::AlreadyClaimed);
        }
        let ghost old_ps = self.presents@;
        p.claimed_by = Some(actor);
        p.purchased = false;
        self.presents.set(p_idx, p);
        proof {
            lemma_presents_to_map_update(old_ps, p_idx as int, p);
            assert(self@.presents
                =~= claim_present(old(self)@, actor, present_id).unwrap().presents);
            assert(self@ == claim_present(old(self)@, actor, present_id).unwrap());
            lemma_claim_present_preserves_wf(old(self)@, actor, present_id);
        }
        Ok(())
    }

    /// Executable checked `unclaim_present`.
    pub fn unclaim_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == unclaim_present(old(self)@, actor, present_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == unclaim_present(old(self)@, actor, present_id)
                }
            },
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::PresentNotFound),
        };
        let mut p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.is_recipient_exec(p, actor) {
            return Err(ProtocolError::SelfActionForbidden);
        }
        let is_claimer = match p.claimed_by {
            Some(b) => b == actor,
            None => false,
        };
        if !is_claimer {
            return Err(ProtocolError::NotClaimedByActor);
        }
        let ghost old_ps = self.presents@;
        p.claimed_by = None;
        p.purchased = false;
        self.presents.set(p_idx, p);
        proof {
            lemma_presents_to_map_update(old_ps, p_idx as int, p);
            assert(self@.presents
                =~= unclaim_present(old(self)@, actor, present_id).unwrap().presents);
            assert(self@ == unclaim_present(old(self)@, actor, present_id).unwrap());
            lemma_unclaim_present_preserves_wf(old(self)@, actor, present_id);
        }
        Ok(())
    }

    /// Executable checked `mark_purchased`.
    pub fn mark_purchased(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        purchased: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == mark_purchased(old(self)@, actor, present_id, purchased)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == mark_purchased(old(self)@, actor, present_id, purchased)
                }
            },
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::PresentNotFound),
        };
        let mut p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::NotGroupMember),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.is_recipient_exec(p, actor) {
            return Err(ProtocolError::SelfActionForbidden);
        }
        let is_claimer = match p.claimed_by {
            Some(b) => b == actor,
            None => false,
        };
        if !is_claimer {
            return Err(ProtocolError::NotClaimedByActor);
        }
        let ghost old_ps = self.presents@;
        p.purchased = purchased;
        self.presents.set(p_idx, p);
        proof {
            lemma_presents_to_map_update(old_ps, p_idx as int, p);
            assert(self@.presents
                =~= mark_purchased(old(self)@, actor, present_id, purchased).unwrap().presents);
            assert(self@ == mark_purchased(old(self)@, actor, present_id, purchased).unwrap());
            lemma_mark_purchased_preserves_wf(old(self)@, actor, present_id, purchased);
        }
        Ok(())
    }

    /// Executable checked `set_total_budget` enforcing strict owner-only mutation.
    pub fn set_total_budget(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        owner: UserId,
        total_budget: Option<u64>,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == set_total_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            opt_u64_to_nat(total_budget),
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == set_total_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            opt_u64_to_nat(total_budget),
                        )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor != owner {
            return Err(ProtocolError::NotBudgetOwner);
        }
        let ghost old_bs = self.budgets@;
        match self.find_budget_idx(group_id, owner) {
            Some(b_idx) => {
                let mut rec = self.budgets[b_idx].clone();
                rec.total_budget = total_budget;
                self.budgets.set(b_idx, rec);
                proof {
                    lemma_budgets_to_map_update(old_bs, b_idx as int, self.budgets@[b_idx as int]);
                    assert(self@.budgets
                        =~= set_total_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            opt_u64_to_nat(total_budget),
                        ).unwrap().budgets);
                    assert(self@
                        == set_total_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            opt_u64_to_nat(total_budget),
                        ).unwrap());
                    lemma_set_total_budget_preserves_wf(
                        old(self)@,
                        actor,
                        group_id,
                        owner,
                        opt_u64_to_nat(total_budget),
                    );
                }
            }
            None => {
                let rec = ExecBudgetRecord {
                    group_id,
                    owner,
                    total_budget,
                    subgroup_budgets: Vec::new(),
                };
                self.budgets.push(rec);
                proof {
                    assert(self.budgets@.drop_last() =~= old_bs);
                    assert(unique_budget_keys(self.budgets@)) by {
                        assert forall|i: int, j: int|
                            0 <= i < self.budgets@.len()
                                && 0 <= j < self.budgets@.len()
                                && i != j
                            implies (self.budgets@[i].group_id, self.budgets@[i].owner)
                                != (self.budgets@[j].group_id, self.budgets@[j].owner)
                        by {
                            if i < old_bs.len() && j < old_bs.len() {
                                assert((old_bs[i].group_id, old_bs[i].owner)
                                    != (old_bs[j].group_id, old_bs[j].owner));
                            } else if i < old_bs.len() {
                                lemma_budgets_to_map_lookup(old_bs, (group_id, owner));
                                assert((old_bs[i].group_id, old_bs[i].owner) != (group_id, owner));
                            } else {
                                lemma_budgets_to_map_lookup(old_bs, (group_id, owner));
                                assert((old_bs[j].group_id, old_bs[j].owner) != (group_id, owner));
                            }
                        }
                        assert forall|i: int| 0 <= i < self.budgets@.len() implies
                            unique_sg_budget_ids(#[trigger] self.budgets@[i].subgroup_budgets@)
                        by {
                            if i < old_bs.len() {
                                assert(self.budgets@[i] == old_bs[i]);
                            }
                        }
                    }
                    assert(self@
                        == set_total_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            opt_u64_to_nat(total_budget),
                        ).unwrap());
                    lemma_set_total_budget_preserves_wf(
                        old(self)@,
                        actor,
                        group_id,
                        owner,
                        opt_u64_to_nat(total_budget),
                    );
                }
            }
        }
        Ok(())
    }

    /// Executable checked `set_subgroup_budget` enforcing strict owner-only mutation.
    pub fn set_subgroup_budget(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        owner: UserId,
        sg_id: SubgroupId,
        limit_cents: u64,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor != owner {
            return Err(ProtocolError::NotBudgetOwner);
        }
        let sg_idx = match self.find_subgroup_idx(sg_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::SubgroupNotFound),
        };
        if self.subgroups[sg_idx].group_id != group_id {
            return Err(ProtocolError::SubgroupWrongGroup);
        }
        let ghost old_bs = self.budgets@;
        match self.find_budget_idx(group_id, owner) {
            Some(b_idx) => {
                let mut rec = self.budgets[b_idx].clone();
                let ghost old_es = rec.subgroup_budgets@;
                let found = Self::find_sg_budget_idx(&rec.subgroup_budgets, sg_id);
                let entry = ExecSubgroupBudgetEntry {
                    subgroup_id: sg_id,
                    limit_cents,
                };
                match found {
                    Some(e_idx) => {
                        rec.subgroup_budgets.set(e_idx, entry);
                        proof {
                            lemma_sg_budgets_to_map_update(old_es, e_idx as int, entry);
                        }
                    }
                    None => {
                        rec.subgroup_budgets.push(entry);
                        proof {
                            assert(rec.subgroup_budgets@.drop_last() =~= old_es);
                            assert(unique_sg_budget_ids(rec.subgroup_budgets@)) by {
                                assert forall|a: int, b: int|
                                    0 <= a < rec.subgroup_budgets@.len()
                                        && 0 <= b < rec.subgroup_budgets@.len()
                                        && a != b
                                    implies rec.subgroup_budgets@[a].subgroup_id
                                        != rec.subgroup_budgets@[b].subgroup_id
                                by {
                                    if a < old_es.len() && b < old_es.len() {
                                        assert(old_es[a].subgroup_id != old_es[b].subgroup_id);
                                    } else if a < old_es.len() {
                                        assert(old_es[a].subgroup_id != sg_id);
                                    } else {
                                        assert(old_es[b].subgroup_id != sg_id);
                                    }
                                }
                            }
                        }
                    }
                }
                self.budgets.set(b_idx, rec);
                proof {
                    lemma_budgets_to_map_update(old_bs, b_idx as int, self.budgets@[b_idx as int]);
                    assert(self@.budgets
                        =~= set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        ).unwrap().budgets);
                    assert(self@
                        == set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        ).unwrap());
                    lemma_set_subgroup_budget_preserves_wf(
                        old(self)@,
                        actor,
                        group_id,
                        owner,
                        sg_id,
                        limit_cents as nat,
                    );
                }
            }
            None => {
                let mut es: Vec<ExecSubgroupBudgetEntry> = Vec::new();
                es.push(ExecSubgroupBudgetEntry {
                    subgroup_id: sg_id,
                    limit_cents,
                });
                let rec = ExecBudgetRecord {
                    group_id,
                    owner,
                    total_budget: None,
                    subgroup_budgets: es,
                };
                self.budgets.push(rec);
                proof {
                    assert(self.budgets@.drop_last() =~= old_bs);
                    let es_seq = self.budgets@.last().subgroup_budgets@;
                    assert(es_seq.len() == 1);
                    assert(es_seq.drop_last() =~= Seq::<ExecSubgroupBudgetEntry>::empty());
                    assert(subgroup_budgets_to_map(es_seq.drop_last())
                        == Map::<SubgroupId, nat>::empty());
                    assert(es_seq.last() == ExecSubgroupBudgetEntry {
                        subgroup_id: sg_id,
                        limit_cents,
                    });
                    assert(subgroup_budgets_to_map(es_seq)
                        =~= Map::empty().insert(sg_id, limit_cents as nat));
                    assert(self.budgets@.last()@ == BudgetPlan {
                        owner,
                        total_budget: None,
                        subgroup_budgets: Map::empty().insert(sg_id, limit_cents as nat),
                    });
                    assert(unique_budget_keys(self.budgets@)) by {
                        assert forall|i: int, j: int|
                            0 <= i < self.budgets@.len()
                                && 0 <= j < self.budgets@.len()
                                && i != j
                            implies (self.budgets@[i].group_id, self.budgets@[i].owner)
                                != (self.budgets@[j].group_id, self.budgets@[j].owner)
                        by {
                            if i < old_bs.len() && j < old_bs.len() {
                                assert((old_bs[i].group_id, old_bs[i].owner)
                                    != (old_bs[j].group_id, old_bs[j].owner));
                            } else if i < old_bs.len() {
                                lemma_budgets_to_map_lookup(old_bs, (group_id, owner));
                                assert((old_bs[i].group_id, old_bs[i].owner) != (group_id, owner));
                            } else {
                                lemma_budgets_to_map_lookup(old_bs, (group_id, owner));
                                assert((old_bs[j].group_id, old_bs[j].owner) != (group_id, owner));
                            }
                        }
                        assert forall|i: int| 0 <= i < self.budgets@.len() implies
                            unique_sg_budget_ids(#[trigger] self.budgets@[i].subgroup_budgets@)
                        by {
                            if i < old_bs.len() {
                                assert(self.budgets@[i] == old_bs[i]);
                            }
                        }
                    }
                    assert(self@.budgets
                        =~= set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        ).unwrap().budgets);
                    assert(self@
                        == set_subgroup_budget(
                            old(self)@,
                            actor,
                            group_id,
                            owner,
                            sg_id,
                            limit_cents as nat,
                        ).unwrap());
                    lemma_set_subgroup_budget_preserves_wf(
                        old(self)@,
                        actor,
                        group_id,
                        owner,
                        sg_id,
                        limit_cents as nat,
                    );
                }
            }
        }
        Ok(())
    }

    fn count_group_managed_persons(&self, group_id: GroupId) -> (res: usize)
        requires
            unique_managed_person_ids(self.managed_persons@),
        ensures
            res as nat == group_managed_persons_dom(self@, group_id).len(),
    {
        let mut count: usize = 0;
        let mut i: usize = 0;
        while i < self.managed_persons.len()
            invariant
                0 <= i <= self.managed_persons.len(),
                count <= i,
                unique_managed_person_ids(self.managed_persons@),
                mp_group_prefix_set(self.managed_persons@, group_id, i as int).len()
                    == count as nat,
            decreases self.managed_persons.len() - i,
        {
            let mp = self.managed_persons[i];
            if mp.group_id == group_id {
                proof {
                    lemma_mp_group_prefix_set_contains(
                        self.managed_persons@,
                        group_id,
                        i as int,
                        mp.id,
                    );
                    assert(!mp_group_prefix_set(self.managed_persons@, group_id, i as int)
                        .contains(mp.id)) by {
                        if mp_group_prefix_set(self.managed_persons@, group_id, i as int)
                            .contains(mp.id)
                        {
                            let j = choose|j: int|
                                0 <= j < i as int
                                    && self.managed_persons@[j].id == mp.id
                                    && self.managed_persons@[j].group_id == group_id;
                            assert(j != i as int);
                            assert(self.managed_persons@[j].id != self.managed_persons@[i as int].id);
                        }
                    }
                }
                count = count + 1;
            }
            i += 1;
        }
        proof {
            let n = self.managed_persons@.len() as int;
            let full = mp_group_prefix_set(self.managed_persons@, group_id, n);
            let dom = group_managed_persons_dom(self@, group_id);
            assert(full =~= dom) by {
                assert forall|x: ManagedPersonId| full.contains(x) == dom.contains(x) by {
                    lemma_mp_group_prefix_set_contains(self.managed_persons@, group_id, n, x);
                    lemma_managed_persons_to_map_lookup(self.managed_persons@, x);
                    if full.contains(x) {
                        let j = choose|j: int|
                            0 <= j < n && self.managed_persons@[j].id == x
                                && self.managed_persons@[j].group_id == group_id;
                        assert(self@.managed_persons.contains_key(x));
                        assert(self@.managed_persons[x] == self.managed_persons@[j]@);
                    }
                    if dom.contains(x) {
                        let j = choose|j: int| 0 <= j < n && self.managed_persons@[j].id == x;
                        assert(self@.managed_persons[x] == self.managed_persons@[j]@);
                        assert(self.managed_persons@[j].group_id == group_id);
                    }
                }
            }
        }
        count
    }

    fn count_group_subgroups(&self, group_id: GroupId) -> (res: usize)
        requires
            unique_subgroup_ids(self.subgroups@),
        ensures
            res as nat == group_subgroups_dom(self@, group_id).len(),
    {
        let mut count: usize = 0;
        let mut i: usize = 0;
        while i < self.subgroups.len()
            invariant
                0 <= i <= self.subgroups.len(),
                count <= i,
                unique_subgroup_ids(self.subgroups@),
                sg_group_prefix_set(self.subgroups@, group_id, i as int).len() == count as nat,
            decreases self.subgroups.len() - i,
        {
            let sg_id = self.subgroups[i].id;
            let sg_group_id = self.subgroups[i].group_id;
            if sg_group_id == group_id {
                proof {
                    lemma_sg_group_prefix_set_contains(self.subgroups@, group_id, i as int, sg_id);
                    assert(!sg_group_prefix_set(self.subgroups@, group_id, i as int)
                        .contains(sg_id)) by {
                        if sg_group_prefix_set(self.subgroups@, group_id, i as int).contains(sg_id)
                        {
                            let j = choose|j: int|
                                0 <= j < i as int
                                    && self.subgroups@[j].id == sg_id
                                    && self.subgroups@[j].group_id == group_id;
                            assert(j != i as int);
                            assert(self.subgroups@[j].id != self.subgroups@[i as int].id);
                        }
                    }
                }
                count = count + 1;
            }
            i += 1;
        }
        proof {
            let n = self.subgroups@.len() as int;
            let full = sg_group_prefix_set(self.subgroups@, group_id, n);
            let dom = group_subgroups_dom(self@, group_id);
            assert(full =~= dom) by {
                assert forall|x: SubgroupId| full.contains(x) == dom.contains(x) by {
                    lemma_sg_group_prefix_set_contains(self.subgroups@, group_id, n, x);
                    lemma_subgroups_to_map_lookup(self.subgroups@, x);
                    if full.contains(x) {
                        let j = choose|j: int|
                            0 <= j < n && self.subgroups@[j].id == x
                                && self.subgroups@[j].group_id == group_id;
                        assert(self@.subgroups.contains_key(x));
                        assert(self@.subgroups[x] == self.subgroups@[j]@);
                    }
                    if dom.contains(x) {
                        let j = choose|j: int| 0 <= j < n && self.subgroups@[j].id == x;
                        assert(self@.subgroups[x] == self.subgroups@[j]@);
                        assert(self.subgroups@[j].group_id == group_id);
                    }
                }
            }
        }
        count
    }

    fn count_group_presents_impact(
        &self,
        actor: UserId,
        group_id: GroupId,
    ) -> (res: (usize, usize, usize))
        requires
            unique_subgroup_ids(self.subgroups@),
            unique_present_ids(self.presents@),
        ensures
            res.0 as nat == group_presents_dom(self@, group_id).len(),
            res.1 as nat == group_actor_claimed_presents_dom(self@, group_id, actor).len(),
            res.2 as nat == group_visible_other_claimed_presents_dom(self@, group_id, actor).len(),
    {
        let mut present_count: usize = 0;
        let mut actor_claimed_count: usize = 0;
        let mut visible_other_claimed_count: usize = 0;
        let mut i: usize = 0;
        while i < self.presents.len()
            invariant
                0 <= i <= self.presents.len(),
                present_count <= i,
                actor_claimed_count <= i,
                visible_other_claimed_count <= i,
                unique_subgroup_ids(self.subgroups@),
                unique_present_ids(self.presents@),
                present_group_prefix_set(self.presents@, group_id, i as int).len()
                    == present_count as nat,
                actor_claimed_prefix_set(self.presents@, group_id, actor, i as int).len()
                    == actor_claimed_count as nat,
                visible_other_claimed_prefix_set(
                    self@,
                    self.presents@,
                    group_id,
                    actor,
                    i as int,
                ).len() == visible_other_claimed_count as nat,
            decreases self.presents.len() - i,
        {
            let p = self.presents[i];
            let in_group = p.group_id == group_id;
            let is_actor_claim = in_group && match p.claimed_by {
                Some(b) => b == actor,
                None => false,
            };
            let is_rec = self.is_recipient_exec(p, actor);
            let is_vis_other = in_group && !is_rec && match p.claimed_by {
                Some(b) => b != actor,
                None => false,
            };

            proof {
                if in_group {
                    lemma_present_group_prefix_set_contains(
                        self.presents@,
                        group_id,
                        i as int,
                        p.id,
                    );
                    assert(!present_group_prefix_set(self.presents@, group_id, i as int)
                        .contains(p.id)) by {
                        if present_group_prefix_set(self.presents@, group_id, i as int)
                            .contains(p.id)
                        {
                            let j = choose|j: int|
                                0 <= j < i as int
                                    && self.presents@[j].id == p.id
                                    && self.presents@[j].group_id == group_id;
                            assert(j != i as int);
                            assert(self.presents@[j].id != self.presents@[i as int].id);
                        }
                    }
                }
                if is_actor_claim {
                    lemma_actor_claimed_prefix_set_contains(
                        self.presents@,
                        group_id,
                        actor,
                        i as int,
                        p.id,
                    );
                    assert(!actor_claimed_prefix_set(self.presents@, group_id, actor, i as int)
                        .contains(p.id)) by {
                        if actor_claimed_prefix_set(self.presents@, group_id, actor, i as int)
                            .contains(p.id)
                        {
                            let j = choose|j: int|
                                0 <= j < i as int
                                    && self.presents@[j].id == p.id
                                    && self.presents@[j].group_id == group_id
                                    && self.presents@[j].claimed_by == Some(actor);
                            assert(j != i as int);
                            assert(self.presents@[j].id != self.presents@[i as int].id);
                        }
                    }
                }
                if is_vis_other {
                    lemma_visible_other_claimed_prefix_set_contains(
                        self@,
                        self.presents@,
                        group_id,
                        actor,
                        i as int,
                        p.id,
                    );
                    assert(!visible_other_claimed_prefix_set(
                        self@,
                        self.presents@,
                        group_id,
                        actor,
                        i as int,
                    ).contains(p.id)) by {
                        if visible_other_claimed_prefix_set(
                            self@,
                            self.presents@,
                            group_id,
                            actor,
                            i as int,
                        ).contains(p.id)
                        {
                            let j = choose|j: int|
                                0 <= j < i as int
                                    && self.presents@[j].id == p.id
                                    && self.presents@[j].group_id == group_id
                                    && !is_recipient(self@, self.presents@[j]@, actor)
                                    && self.presents@[j].claimed_by.is_some()
                                    && self.presents@[j].claimed_by != Some(actor);
                            assert(j != i as int);
                            assert(self.presents@[j].id != self.presents@[i as int].id);
                        }
                    }
                }
            }

            if in_group {
                present_count = present_count + 1;
            }
            if is_actor_claim {
                actor_claimed_count = actor_claimed_count + 1;
            }
            if is_vis_other {
                visible_other_claimed_count = visible_other_claimed_count + 1;
            }
            i += 1;
        }
        proof {
            let n = self.presents@.len() as int;
            assert(present_group_prefix_set(self.presents@, group_id, n)
                =~= group_presents_dom(self@, group_id)) by {
                assert forall|x: PresentId|
                    present_group_prefix_set(self.presents@, group_id, n).contains(x)
                        == group_presents_dom(self@, group_id).contains(x)
                by {
                    lemma_present_group_prefix_set_contains(self.presents@, group_id, n, x);
                    lemma_presents_to_map_lookup(self.presents@, x);
                    if present_group_prefix_set(self.presents@, group_id, n).contains(x) {
                        let j = choose|j: int|
                            0 <= j < n && self.presents@[j].id == x
                                && self.presents@[j].group_id == group_id;
                        assert(self@.presents.contains_key(x));
                        assert(self@.presents[x] == self.presents@[j]@);
                    }
                    if group_presents_dom(self@, group_id).contains(x) {
                        let j = choose|j: int| 0 <= j < n && self.presents@[j].id == x;
                        assert(self@.presents[x] == self.presents@[j]@);
                        assert(self.presents@[j].group_id == group_id);
                    }
                }
            }
            assert(actor_claimed_prefix_set(self.presents@, group_id, actor, n)
                =~= group_actor_claimed_presents_dom(self@, group_id, actor)) by {
                assert forall|x: PresentId|
                    actor_claimed_prefix_set(self.presents@, group_id, actor, n).contains(x)
                        == group_actor_claimed_presents_dom(self@, group_id, actor).contains(x)
                by {
                    lemma_actor_claimed_prefix_set_contains(self.presents@, group_id, actor, n, x);
                    lemma_presents_to_map_lookup(self.presents@, x);
                    if actor_claimed_prefix_set(self.presents@, group_id, actor, n).contains(x) {
                        let j = choose|j: int|
                            0 <= j < n && self.presents@[j].id == x
                                && self.presents@[j].group_id == group_id
                                && self.presents@[j].claimed_by == Some(actor);
                        assert(self@.presents.contains_key(x));
                        assert(self@.presents[x] == self.presents@[j]@);
                    }
                    if group_actor_claimed_presents_dom(self@, group_id, actor).contains(x) {
                        let j = choose|j: int| 0 <= j < n && self.presents@[j].id == x;
                        assert(self@.presents[x] == self.presents@[j]@);
                    }
                }
            }
            assert(visible_other_claimed_prefix_set(self@, self.presents@, group_id, actor, n)
                =~= group_visible_other_claimed_presents_dom(self@, group_id, actor)) by {
                assert forall|x: PresentId|
                    visible_other_claimed_prefix_set(self@, self.presents@, group_id, actor, n)
                        .contains(x)
                        == group_visible_other_claimed_presents_dom(self@, group_id, actor)
                            .contains(x)
                by {
                    lemma_visible_other_claimed_prefix_set_contains(
                        self@,
                        self.presents@,
                        group_id,
                        actor,
                        n,
                        x,
                    );
                    lemma_presents_to_map_lookup(self.presents@, x);
                    if visible_other_claimed_prefix_set(self@, self.presents@, group_id, actor, n)
                        .contains(x)
                    {
                        let j = choose|j: int|
                            0 <= j < n && self.presents@[j].id == x
                                && self.presents@[j].group_id == group_id
                                && !is_recipient(self@, self.presents@[j]@, actor)
                                && self.presents@[j].claimed_by.is_some()
                                && self.presents@[j].claimed_by != Some(actor);
                        assert(self@.presents.contains_key(x));
                        assert(self@.presents[x] == self.presents@[j]@);
                    }
                    if group_visible_other_claimed_presents_dom(self@, group_id, actor).contains(x)
                    {
                        let j = choose|j: int| 0 <= j < n && self.presents@[j].id == x;
                        assert(self@.presents[x] == self.presents@[j]@);
                    }
                }
            }
        }
        (present_count, actor_claimed_count, visible_other_claimed_count)
    }

    /// Executable checked Surprise-Shield-safe `preview_delete_group`.
    pub fn preview_delete_group(
        &self,
        actor: UserId,
        group_id: GroupId,
    ) -> (res: Result<ExecDeleteGroupPreview, ProtocolError>)
        requires
            self.exec_wf(),
        ensures
            match res {
                Ok(p) => preview_delete_group(self@, actor, group_id) == Ok(p@),
                Err(e) => preview_delete_group(self@, actor, group_id) == Err(e),
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.groups[g_idx].created_by != actor {
            return Err(ProtocolError::Forbidden);
        }
        let member_count = self.groups[g_idx].members.len();
        proof {
            assert(unique_u64(self.groups@[g_idx as int].members@));
            lemma_unique_u64_to_set_len(self.groups@[g_idx as int].members@);
        }
        let managed_person_count = self.count_group_managed_persons(group_id);
        let subgroup_count = self.count_group_subgroups(group_id);
        let (present_count, actor_claimed_count, visible_other_claimed_count) =
            self.count_group_presents_impact(actor, group_id);
        Ok(ExecDeleteGroupPreview {
            member_count,
            managed_person_count,
            subgroup_count,
            present_count,
            actor_claimed_count,
            visible_other_claimed_count,
        })
    }

    fn filter_managed_persons_not_in_group(
        mps: &Vec<ExecManagedPerson>,
        group_id: GroupId,
    ) -> (res: Vec<ExecManagedPerson>)
        requires
            unique_managed_person_ids(mps@),
        ensures
            unique_managed_person_ids(res@),
            managed_persons_to_map(res@) =~= managed_persons_to_map(mps@).restrict(
                managed_persons_to_map(mps@).dom().filter(
                    |mp_id: ManagedPersonId| managed_persons_to_map(mps@)[mp_id].group_id != group_id,
                ),
            ),
    {
        let mut res: Vec<ExecManagedPerson> = Vec::new();
        let mut i: usize = 0;
        while i < mps.len()
            invariant
                0 <= i <= mps.len(),
                unique_managed_person_ids(mps@),
                unique_managed_person_ids(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int| 0 <= j < i && mps@[j] == res@[k])
                            && res@[k].group_id != group_id
                    ),
                forall|j: int|
                    0 <= j < i && mps@[j].group_id != group_id
                        ==> (exists|k: int| 0 <= k < res@.len() && res@[k] == mps@[j]),
            decreases mps.len() - i,
        {
            let mp = mps[i];
            if mp.group_id != group_id {
                let ghost old_res = res@;
                res.push(mp);
                proof {
                    assert(unique_managed_person_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int| 0 <= j < i && mps@[j] == old_res[a];
                                assert(ja != i as int);
                                assert(mps@[ja].id != mps@[i as int].id);
                            } else {
                                let jb = choose|j: int| 0 <= j < i && mps@[j] == old_res[b];
                                assert(jb != i as int);
                                assert(mps@[jb].id != mps@[i as int].id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && mps@[j].group_id != group_id
                        implies (exists|k: int| 0 <= k < res@.len() && res@[k] == mps@[j])
                    by {
                        if j < i as int {
                            let k = choose|k: int| 0 <= k < old_res.len() && old_res[k] == mps@[j];
                            assert(0 <= k < res@.len() && res@[k] == mps@[j]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k] == mps@[i as int]);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = managed_persons_to_map(res@);
            let old_m = managed_persons_to_map(mps@);
            let keep = old_m.dom().filter(|mp_id: ManagedPersonId| old_m[mp_id].group_id != group_id);
            let m2 = old_m.restrict(keep);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|mp_id: ManagedPersonId| m1.contains_key(mp_id) == m2.contains_key(mp_id) by {
                    lemma_managed_persons_to_map_lookup(res@, mp_id);
                    lemma_managed_persons_to_map_lookup(mps@, mp_id);
                    if m1.contains_key(mp_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == mp_id;
                        let j = choose|j: int| 0 <= j < mps@.len() && mps@[j] == res@[k];
                        assert(old_m.contains_key(mp_id));
                        assert(old_m[mp_id] == mps@[j]@);
                        assert(old_m[mp_id].group_id != group_id);
                    }
                    if m2.contains_key(mp_id) {
                        let j = choose|j: int| 0 <= j < mps@.len() && mps@[j].id == mp_id;
                        assert(old_m[mp_id] == mps@[j]@);
                        assert(mps@[j].group_id != group_id);
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k] == mps@[j];
                        assert(res@[k].id == mp_id);
                    }
                }
            }
            assert forall|mp_id: ManagedPersonId| m1.contains_key(mp_id) implies m1[mp_id] == m2[mp_id] by {
                lemma_managed_persons_to_map_lookup(res@, mp_id);
                lemma_managed_persons_to_map_lookup(mps@, mp_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == mp_id;
                let j = choose|j: int| 0 <= j < mps@.len() && mps@[j] == res@[k];
                assert(m1[mp_id] == res@[k]@);
                assert(old_m[mp_id] == mps@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn filter_subgroups_not_in_group(
        sgs: &Vec<ExecSubgroup>,
        group_id: GroupId,
    ) -> (res: Vec<ExecSubgroup>)
        requires
            unique_subgroup_ids(sgs@),
        ensures
            unique_subgroup_ids(res@),
            subgroups_to_map(res@) =~= subgroups_to_map(sgs@).restrict(
                subgroups_to_map(sgs@).dom().filter(
                    |sg_id: SubgroupId| subgroups_to_map(sgs@)[sg_id].group_id != group_id,
                ),
            ),
    {
        let mut res: Vec<ExecSubgroup> = Vec::new();
        let mut i: usize = 0;
        while i < sgs.len()
            invariant
                0 <= i <= sgs.len(),
                unique_subgroup_ids(sgs@),
                unique_subgroup_ids(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int|
                            0 <= j < i && sgs@[j].id == res@[k].id
                                && sgs@[j].group_id == res@[k].group_id
                                && sgs@[j]@ == res@[k]@)
                            && res@[k].group_id != group_id
                    ),
                forall|j: int|
                    0 <= j < i && sgs@[j].group_id != group_id
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == sgs@[j].id
                                && res@[k].group_id == sgs@[j].group_id
                                && res@[k]@ == sgs@[j]@),
            decreases sgs.len() - i,
        {
            if sgs[i].group_id != group_id {
                let sg = ExecSubgroup {
                    id: sgs[i].id,
                    group_id: sgs[i].group_id,
                    account_members: sgs[i].account_members.clone(),
                    managed_members: sgs[i].managed_members.clone(),
                };
                let ghost old_res = res@;
                res.push(sg);
                proof {
                    assert(res@[old_res.len() as int].account_members@
                        =~= sgs@[i as int].account_members@);
                    assert(res@[old_res.len() as int].managed_members@
                        =~= sgs@[i as int].managed_members@);
                    assert(res@[old_res.len() as int]@ == sgs@[i as int]@);
                    assert(unique_subgroup_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int|
                                    0 <= j < i && sgs@[j].id == old_res[a].id
                                        && sgs@[j].group_id == old_res[a].group_id
                                        && sgs@[j]@ == old_res[a]@;
                                assert(ja != i as int);
                                assert(sgs@[ja].id != sgs@[i as int].id);
                            } else {
                                let jb = choose|j: int|
                                    0 <= j < i && sgs@[j].id == old_res[b].id
                                        && sgs@[j].group_id == old_res[b].group_id
                                        && sgs@[j]@ == old_res[b]@;
                                assert(jb != i as int);
                                assert(sgs@[jb].id != sgs@[i as int].id);
                            }
                        }
                    }
                    assert forall|k: int|
                        0 <= k < res@.len()
                        implies (
                            (exists|j: int|
                                0 <= j < (i + 1) as int && sgs@[j].id == res@[k].id
                                    && sgs@[j].group_id == res@[k].group_id
                                    && sgs@[j]@ == res@[k]@)
                                && res@[k].group_id != group_id
                        )
                    by {
                        if k < old_res.len() {
                            let j = choose|j: int|
                                0 <= j < i && sgs@[j].id == old_res[k].id
                                    && sgs@[j].group_id == old_res[k].group_id
                                    && sgs@[j]@ == old_res[k]@;
                            assert(0 <= j < (i + 1) as int);
                        } else {
                            let j = i as int;
                            assert(0 <= j < (i + 1) as int && sgs@[j].id == res@[k].id
                                && sgs@[j].group_id == res@[k].group_id
                                && sgs@[j]@ == res@[k]@);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && sgs@[j].group_id != group_id
                        implies (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == sgs@[j].id
                                && res@[k].group_id == sgs@[j].group_id
                                && res@[k]@ == sgs@[j]@)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len() && old_res[k].id == sgs@[j].id
                                    && old_res[k].group_id == sgs@[j].group_id
                                    && old_res[k]@ == sgs@[j]@;
                            assert(0 <= k < res@.len() && res@[k] == old_res[k]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k].id == sgs@[i as int].id
                                && res@[k].group_id == sgs@[i as int].group_id
                                && res@[k]@ == sgs@[i as int]@);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = subgroups_to_map(res@);
            let old_m = subgroups_to_map(sgs@);
            let keep = old_m.dom().filter(|sg_id: SubgroupId| old_m[sg_id].group_id != group_id);
            let m2 = old_m.restrict(keep);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|sg_id: SubgroupId| m1.contains_key(sg_id) == m2.contains_key(sg_id) by {
                    lemma_subgroups_to_map_lookup(res@, sg_id);
                    lemma_subgroups_to_map_lookup(sgs@, sg_id);
                    if m1.contains_key(sg_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == sg_id;
                        let j = choose|j: int|
                            0 <= j < sgs@.len() && sgs@[j].id == res@[k].id
                                && sgs@[j].group_id == res@[k].group_id
                                && sgs@[j]@ == res@[k]@;
                        assert(old_m.contains_key(sg_id));
                        assert(old_m[sg_id] == sgs@[j]@);
                        assert(old_m[sg_id].group_id != group_id);
                    }
                    if m2.contains_key(sg_id) {
                        let j = choose|j: int| 0 <= j < sgs@.len() && sgs@[j].id == sg_id;
                        assert(old_m[sg_id] == sgs@[j]@);
                        assert(sgs@[j].group_id != group_id);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == sgs@[j].id
                                && res@[k].group_id == sgs@[j].group_id
                                && res@[k]@ == sgs@[j]@;
                        assert(res@[k].id == sg_id);
                    }
                }
            }
            assert forall|sg_id: SubgroupId| m1.contains_key(sg_id) implies m1[sg_id] == m2[sg_id] by {
                lemma_subgroups_to_map_lookup(res@, sg_id);
                lemma_subgroups_to_map_lookup(sgs@, sg_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == sg_id;
                let j = choose|j: int|
                    0 <= j < sgs@.len() && sgs@[j].id == res@[k].id
                        && sgs@[j].group_id == res@[k].group_id
                        && sgs@[j]@ == res@[k]@;
                assert(m1[sg_id] == res@[k]@);
                assert(old_m[sg_id] == sgs@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn filter_presents_not_in_group(
        ps: &Vec<ExecPresent>,
        group_id: GroupId,
    ) -> (res: Vec<ExecPresent>)
        requires
            unique_present_ids(ps@),
        ensures
            unique_present_ids(res@),
            presents_to_map(res@) =~= presents_to_map(ps@).restrict(
                presents_to_map(ps@).dom().filter(
                    |p_id: PresentId| presents_to_map(ps@)[p_id].group_id != group_id,
                ),
            ),
    {
        let mut res: Vec<ExecPresent> = Vec::new();
        let mut i: usize = 0;
        while i < ps.len()
            invariant
                0 <= i <= ps.len(),
                unique_present_ids(ps@),
                unique_present_ids(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int| 0 <= j < i && ps@[j] == res@[k])
                            && res@[k].group_id != group_id
                    ),
                forall|j: int|
                    0 <= j < i && ps@[j].group_id != group_id
                        ==> (exists|k: int| 0 <= k < res@.len() && res@[k] == ps@[j]),
            decreases ps.len() - i,
        {
            let p = ps[i];
            if p.group_id != group_id {
                let ghost old_res = res@;
                res.push(p);
                proof {
                    assert(unique_present_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int| 0 <= j < i && ps@[j] == old_res[a];
                                assert(ja != i as int);
                                assert(ps@[ja].id != ps@[i as int].id);
                            } else {
                                let jb = choose|j: int| 0 <= j < i && ps@[j] == old_res[b];
                                assert(jb != i as int);
                                assert(ps@[jb].id != ps@[i as int].id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && ps@[j].group_id != group_id
                        implies (exists|k: int| 0 <= k < res@.len() && res@[k] == ps@[j])
                    by {
                        if j < i as int {
                            let k = choose|k: int| 0 <= k < old_res.len() && old_res[k] == ps@[j];
                            assert(0 <= k < res@.len() && res@[k] == ps@[j]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k] == ps@[i as int]);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = presents_to_map(res@);
            let old_m = presents_to_map(ps@);
            let keep = old_m.dom().filter(|p_id: PresentId| old_m[p_id].group_id != group_id);
            let m2 = old_m.restrict(keep);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|p_id: PresentId| m1.contains_key(p_id) == m2.contains_key(p_id) by {
                    lemma_presents_to_map_lookup(res@, p_id);
                    lemma_presents_to_map_lookup(ps@, p_id);
                    if m1.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                        let j = choose|j: int| 0 <= j < ps@.len() && ps@[j] == res@[k];
                        assert(old_m.contains_key(p_id));
                        assert(old_m[p_id] == ps@[j]@);
                        assert(old_m[p_id].group_id != group_id);
                    }
                    if m2.contains_key(p_id) {
                        let j = choose|j: int| 0 <= j < ps@.len() && ps@[j].id == p_id;
                        assert(old_m[p_id] == ps@[j]@);
                        assert(ps@[j].group_id != group_id);
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k] == ps@[j];
                        assert(res@[k].id == p_id);
                    }
                }
            }
            assert forall|p_id: PresentId| m1.contains_key(p_id) implies m1[p_id] == m2[p_id] by {
                lemma_presents_to_map_lookup(res@, p_id);
                lemma_presents_to_map_lookup(ps@, p_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                let j = choose|j: int| 0 <= j < ps@.len() && ps@[j] == res@[k];
                assert(m1[p_id] == res@[k]@);
                assert(old_m[p_id] == ps@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn filter_budgets_not_in_group(
        bs: &Vec<ExecBudgetRecord>,
        group_id: GroupId,
    ) -> (res: Vec<ExecBudgetRecord>)
        requires
            unique_budget_keys(bs@),
        ensures
            unique_budget_keys(res@),
            budgets_to_map(res@) =~= budgets_to_map(bs@).restrict(
                budgets_to_map(bs@).dom().filter(|key: (GroupId, UserId)| key.0 != group_id),
            ),
    {
        let mut res: Vec<ExecBudgetRecord> = Vec::new();
        let mut i: usize = 0;
        while i < bs.len()
            invariant
                0 <= i <= bs.len(),
                unique_budget_keys(bs@),
                unique_budget_keys(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int|
                            0 <= j < i && bs@[j].group_id == res@[k].group_id
                                && bs@[j].owner == res@[k].owner
                                && bs@[j].subgroup_budgets@ == res@[k].subgroup_budgets@
                                && bs@[j]@ == res@[k]@)
                            && res@[k].group_id != group_id
                    ),
                forall|j: int|
                    0 <= j < i && bs@[j].group_id != group_id
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].group_id == bs@[j].group_id
                                && res@[k].owner == bs@[j].owner
                                && res@[k].subgroup_budgets@ == bs@[j].subgroup_budgets@
                                && res@[k]@ == bs@[j]@),
            decreases bs.len() - i,
        {
            if bs[i].group_id != group_id {
                let rec = ExecBudgetRecord {
                    group_id: bs[i].group_id,
                    owner: bs[i].owner,
                    total_budget: bs[i].total_budget,
                    subgroup_budgets: bs[i].subgroup_budgets.clone(),
                };
                let ghost old_res = res@;
                res.push(rec);
                proof {
                    assert(res@[old_res.len() as int].subgroup_budgets@
                        =~= bs@[i as int].subgroup_budgets@);
                    assert(res@[old_res.len() as int]@ == bs@[i as int]@);
                    assert(unique_budget_keys(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies (res@[a].group_id, res@[a].owner)
                                != (res@[b].group_id, res@[b].owner)
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int|
                                    0 <= j < i && bs@[j].group_id == old_res[a].group_id
                                        && bs@[j].owner == old_res[a].owner
                                        && bs@[j].subgroup_budgets@ == old_res[a].subgroup_budgets@
                                        && bs@[j]@ == old_res[a]@;
                                assert(ja != i as int);
                                assert((bs@[ja].group_id, bs@[ja].owner)
                                    != (bs@[i as int].group_id, bs@[i as int].owner));
                            } else {
                                let jb = choose|j: int|
                                    0 <= j < i && bs@[j].group_id == old_res[b].group_id
                                        && bs@[j].owner == old_res[b].owner
                                        && bs@[j].subgroup_budgets@ == old_res[b].subgroup_budgets@
                                        && bs@[j]@ == old_res[b]@;
                                assert(jb != i as int);
                                assert((bs@[jb].group_id, bs@[jb].owner)
                                    != (bs@[i as int].group_id, bs@[i as int].owner));
                            }
                        }
                        assert forall|a: int|
                            0 <= a < res@.len()
                            implies unique_sg_budget_ids(#[trigger] res@[a].subgroup_budgets@)
                        by {
                            if a < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(unique_sg_budget_ids(old_res[a].subgroup_budgets@));
                            } else {
                                assert(res@[a].subgroup_budgets@ == bs@[i as int].subgroup_budgets@);
                                assert(unique_sg_budget_ids(bs@[i as int].subgroup_budgets@));
                            }
                        }
                    }
                    assert forall|k: int|
                        0 <= k < res@.len()
                        implies (
                            (exists|j: int|
                                0 <= j < (i + 1) as int && bs@[j].group_id == res@[k].group_id
                                    && bs@[j].owner == res@[k].owner
                                    && bs@[j].subgroup_budgets@ == res@[k].subgroup_budgets@
                                    && bs@[j]@ == res@[k]@)
                                && res@[k].group_id != group_id
                        )
                    by {
                        if k < old_res.len() {
                            let j = choose|j: int|
                                0 <= j < i && bs@[j].group_id == old_res[k].group_id
                                    && bs@[j].owner == old_res[k].owner
                                    && bs@[j].subgroup_budgets@ == old_res[k].subgroup_budgets@
                                    && bs@[j]@ == old_res[k]@;
                            assert(0 <= j < (i + 1) as int);
                        } else {
                            let j = i as int;
                            assert(0 <= j < (i + 1) as int && bs@[j].group_id == res@[k].group_id
                                && bs@[j].owner == res@[k].owner
                                && bs@[j].subgroup_budgets@ == res@[k].subgroup_budgets@
                                && bs@[j]@ == res@[k]@);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && bs@[j].group_id != group_id
                        implies (exists|k: int|
                            0 <= k < res@.len() && res@[k].group_id == bs@[j].group_id
                                && res@[k].owner == bs@[j].owner
                                && res@[k].subgroup_budgets@ == bs@[j].subgroup_budgets@
                                && res@[k]@ == bs@[j]@)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len() && old_res[k].group_id == bs@[j].group_id
                                    && old_res[k].owner == bs@[j].owner
                                    && old_res[k].subgroup_budgets@ == bs@[j].subgroup_budgets@
                                    && old_res[k]@ == bs@[j]@;
                            assert(0 <= k < res@.len() && res@[k] == old_res[k]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k].group_id == bs@[i as int].group_id
                                && res@[k].owner == bs@[i as int].owner
                                && res@[k].subgroup_budgets@ == bs@[i as int].subgroup_budgets@
                                && res@[k]@ == bs@[i as int]@);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = budgets_to_map(res@);
            let old_m = budgets_to_map(bs@);
            let keep = old_m.dom().filter(|key: (GroupId, UserId)| key.0 != group_id);
            let m2 = old_m.restrict(keep);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|key: (GroupId, UserId)| m1.contains_key(key) == m2.contains_key(key) by {
                    lemma_budgets_to_map_lookup(res@, key);
                    lemma_budgets_to_map_lookup(bs@, key);
                    if m1.contains_key(key) {
                        let k = choose|k: int|
                            0 <= k < res@.len() && (res@[k].group_id, res@[k].owner) == key;
                        let j = choose|j: int|
                            0 <= j < bs@.len() && bs@[j].group_id == res@[k].group_id
                                && bs@[j].owner == res@[k].owner
                                && bs@[j].subgroup_budgets@ == res@[k].subgroup_budgets@
                                && bs@[j]@ == res@[k]@;
                        assert(old_m.contains_key(key));
                        assert(key.0 != group_id);
                    }
                    if m2.contains_key(key) {
                        let j = choose|j: int|
                            0 <= j < bs@.len() && (bs@[j].group_id, bs@[j].owner) == key;
                        assert(bs@[j].group_id != group_id);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].group_id == bs@[j].group_id
                                && res@[k].owner == bs@[j].owner
                                && res@[k].subgroup_budgets@ == bs@[j].subgroup_budgets@
                                && res@[k]@ == bs@[j]@;
                        assert((res@[k].group_id, res@[k].owner) == key);
                    }
                }
            }
            assert forall|key: (GroupId, UserId)| m1.contains_key(key) implies m1[key] == m2[key] by {
                lemma_budgets_to_map_lookup(res@, key);
                lemma_budgets_to_map_lookup(bs@, key);
                let k = choose|k: int|
                    0 <= k < res@.len() && (res@[k].group_id, res@[k].owner) == key;
                let j = choose|j: int|
                    0 <= j < bs@.len() && bs@[j].group_id == res@[k].group_id
                        && bs@[j].owner == res@[k].owner
                        && bs@[j].subgroup_budgets@ == res@[k].subgroup_budgets@
                        && bs@[j]@ == res@[k]@;
                assert(m1[key] == res@[k]@);
                assert(old_m[key] == bs@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    /// Executable checked safe atomic `delete_group`.
    /// Removes `group_id` and all its managed persons, subgroups, presents, and budgets,
    /// preserving `exec_wf()` and leaving every other group 100% intact.
    pub fn delete_group(
        &mut self,
        actor: UserId,
        group_id: GroupId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == delete_group(old(self)@, actor, group_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == delete_group(old(self)@, actor, group_id)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.groups[g_idx].created_by != actor {
            return Err(ProtocolError::Forbidden);
        }
        let ghost old_gs = self.groups@;
        let new_mps = Self::filter_managed_persons_not_in_group(&self.managed_persons, group_id);
        let new_sgs = Self::filter_subgroups_not_in_group(&self.subgroups, group_id);
        let new_ps = Self::filter_presents_not_in_group(&self.presents, group_id);
        let new_bs = Self::filter_budgets_not_in_group(&self.budgets, group_id);
        let _removed_group = self.groups.remove(g_idx);
        self.managed_persons = new_mps;
        self.subgroups = new_sgs;
        self.presents = new_ps;
        self.budgets = new_bs;
        proof {
            lemma_groups_to_map_remove(old_gs, g_idx as int);
            let spec_next = delete_group(old(self)@, actor, group_id).unwrap();
            assert(self@.groups =~= spec_next.groups);
            assert(self@.managed_persons =~= spec_next.managed_persons);
            assert(self@.subgroups =~= spec_next.subgroups);
            assert(self@.presents =~= spec_next.presents);
            assert(self@.budgets =~= spec_next.budgets);
            assert(self@ == spec_next);
            lemma_delete_group_preserves_wf_and_isolates_other_groups(old(self)@, actor, group_id);
        }
        Ok(())
    }

    fn find_mail_pref_idx(&self, user_id: UserId) -> (res: Option<usize>)
        requires
            unique_mail_pref_users(self.mail_prefs@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.mail_prefs@.len()
                    &&& self.mail_prefs@[idx as int].user_id == user_id
                    &&& self@.mail_prefs.contains_key(user_id)
                    &&& self@.mail_prefs[user_id] == self.mail_prefs@[idx as int].prefs
                }
                None => !self@.mail_prefs.contains_key(user_id),
            },
    {
        let mut i: usize = 0;
        while i < self.mail_prefs.len()
            invariant
                0 <= i <= self.mail_prefs.len(),
                unique_mail_pref_users(self.mail_prefs@),
                forall|j: int| 0 <= j < i ==> self.mail_prefs@[j].user_id != user_id,
            decreases self.mail_prefs.len() - i,
        {
            if self.mail_prefs[i].user_id == user_id {
                proof {
                    lemma_mail_prefs_to_map_lookup(self.mail_prefs@, user_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_mail_prefs_to_map_lookup(self.mail_prefs@, user_id);
        }
        None
    }

    /// Executable lookup of a user's effective mail preferences (defaulting to all-enabled).
    pub fn get_mail_preferences(&self, user_id: UserId) -> (res: MailPreferences)
        requires
            self.exec_wf(),
        ensures
            res == user_mail_prefs(self@, user_id),
    {
        match self.find_mail_pref_idx(user_id) {
            Some(idx) => self.mail_prefs[idx].prefs,
            None => exec_default_mail_preferences(),
        }
    }

    /// Executable update of a user's third-party email notification preferences.
    pub fn set_mail_preferences(
        &mut self,
        user_id: UserId,
        prefs: MailPreferences,
    )
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            Ok(final(self)@) == set_mail_preferences(old(self)@, user_id, prefs),
    {
        let entry = ExecMailPrefEntry { user_id, prefs };
        match self.find_mail_pref_idx(user_id) {
            Some(idx) => {
                let ghost old_ms = self.mail_prefs@;
                self.mail_prefs.set(idx, entry);
                proof {
                    lemma_mail_prefs_to_map_update(old_ms, idx as int, entry);
                    lemma_set_mail_preferences_preserves_wf(old(self)@, user_id, prefs);
                    assert(self@.mail_prefs =~= old(self)@.mail_prefs.insert(user_id, prefs));
                    assert(self@ == set_mail_preferences(old(self)@, user_id, prefs).unwrap());
                }
            }
            None => {
                let ghost old_ms = self.mail_prefs@;
                self.mail_prefs.push(entry);
                proof {
                    assert(unique_mail_pref_users(self.mail_prefs@)) by {
                        assert forall|i: int, j: int|
                            0 <= i < self.mail_prefs@.len()
                                && 0 <= j < self.mail_prefs@.len()
                                && i != j
                            implies self.mail_prefs@[i].user_id != self.mail_prefs@[j].user_id
                        by {
                            if i == old_ms.len() {
                                lemma_mail_prefs_to_map_lookup(old_ms, user_id);
                                assert(old_ms[j].user_id != user_id);
                            } else if j == old_ms.len() {
                                lemma_mail_prefs_to_map_lookup(old_ms, user_id);
                                assert(old_ms[i].user_id != user_id);
                            }
                        }
                    }
                    assert(self.mail_prefs@.drop_last() =~= old_ms);
                    assert(self.mail_prefs@.last() == entry);
                    assert(self@.mail_prefs =~= old(self)@.mail_prefs.insert(user_id, prefs));
                    lemma_set_mail_preferences_preserves_wf(old(self)@, user_id, prefs);
                    assert(self@ == set_mail_preferences(old(self)@, user_id, prefs).unwrap());
                }
            }
        }
    }

    fn exec_is_mail_recipient_for_present_event(
        &self,
        actor: UserId,
        present_id: PresentId,
        p_idx: usize,
        g_idx: usize,
        kind: MailEventKind,
        u: UserId,
    ) -> (res: bool)
        requires
            self.exec_wf(),
            (p_idx as int) < self.presents@.len(),
            self.presents@[p_idx as int].id == present_id,
            self@.presents.contains_key(present_id),
            self@.presents[present_id] == self.presents@[p_idx as int]@,
            (g_idx as int) < self.groups@.len(),
            self.groups@[g_idx as int].id == self.presents@[p_idx as int].group_id,
            self@.groups.contains_key(self.presents@[p_idx as int].group_id),
            self@.groups[self.presents@[p_idx as int].group_id] == self.groups@[g_idx as int]@,
            self@.groups[self.presents@[p_idx as int].group_id].members.contains(u),
        ensures
            res == mail_recipients_for_present_event(self@, actor, present_id, kind).contains(u),
    {
        let p = self.presents[p_idx];
        match kind {
            MailEventKind::ClaimedWishEdited | MailEventKind::ClaimedWishRemoved => {
                match p.claimed_by {
                    Some(buyer) => {
                        if u == buyer && buyer != actor && !self.is_recipient_exec(p, buyer) {
                            exec_should_deliver_auto_mail(self.get_mail_preferences(buyer), kind)
                        } else {
                            false
                        }
                    }
                    None => false,
                }
            }
            MailEventKind::ClaimReleased => {
                if u != actor && !self.is_recipient_exec(p, u) {
                    exec_should_deliver_auto_mail(self.get_mail_preferences(u), kind)
                } else {
                    false
                }
            }
            MailEventKind::WishAdded => {
                if u != actor {
                    exec_should_deliver_auto_mail(self.get_mail_preferences(u), kind)
                } else {
                    false
                }
            }
            MailEventKind::CircleInvite
            | MailEventKind::ShoppingListSummary
            | MailEventKind::WishlistReminder
            | MailEventKind::TestEmail
            | MailEventKind::MemberJoined
            | MailEventKind::GroupDeleted => false,
        }
    }

    /// Executable recipient selector for present-scoped automatic emails,
    /// refined 1-to-1 against `mail_recipients_for_present_event`.
    pub fn exec_select_mail_recipients_for_present_event(
        &self,
        actor: UserId,
        present_id: PresentId,
        kind: MailEventKind,
    ) -> (res: Vec<UserId>)
        requires
            self.exec_wf(),
        ensures
            unique_u64(res@),
            res@.to_set() =~= mail_recipients_for_present_event(self@, actor, present_id, kind),
            forall|i: int|
                0 <= i < res@.len()
                    ==> mail_recipients_for_present_event(self@, actor, present_id, kind)
                        .contains(res@[i]),
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Vec::new(),
        };
        let group_id = self.presents[p_idx].group_id;
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Vec::new(),
        };
        let mut res: Vec<UserId> = Vec::new();
        let mut i: usize = 0;
        let members_len = self.groups[g_idx].members.len();
        while i < members_len
            invariant
                0 <= i <= members_len,
                members_len == self.groups@[g_idx as int].members@.len(),
                self.exec_wf(),
                (p_idx as int) < self.presents@.len(),
                self.presents@[p_idx as int].id == present_id,
                self@.presents.contains_key(present_id),
                self@.presents[present_id] == self.presents@[p_idx as int]@,
                (g_idx as int) < self.groups@.len(),
                self.groups@[g_idx as int].id == group_id,
                group_id == self.presents@[p_idx as int].group_id,
                self@.groups.contains_key(group_id),
                self@.groups[group_id] == self.groups@[g_idx as int]@,
                unique_u64(res@),
                forall|u: UserId|
                    res@.to_set().contains(u) <==> (
                        self.groups@[g_idx as int].members@.subrange(0, i as int).to_set()
                            .contains(u)
                            && mail_recipients_for_present_event(self@, actor, present_id, kind)
                                .contains(u)
                    ),
            decreases members_len - i,
        {
            let u = self.groups[g_idx].members[i];
            assert(self.groups@[g_idx as int].members@[i as int] == u);
            assert(self@.groups[group_id].members.contains(u));
            let selected = self.exec_is_mail_recipient_for_present_event(
                actor,
                present_id,
                p_idx,
                g_idx,
                kind,
                u,
            );
            let ghost prev_prefix = self.groups@[g_idx as int].members@.subrange(0, i as int);
            let ghost next_prefix = self.groups@[g_idx as int].members@.subrange(0, (i + 1) as int);
            assert(next_prefix =~= prev_prefix.push(u));
            assert(next_prefix.to_set() =~= prev_prefix.to_set().insert(u)) by {
                assert forall|x: UserId|
                    next_prefix.to_set().contains(x) == prev_prefix.to_set().insert(u).contains(x)
                by {
                    if next_prefix.to_set().contains(x) {
                        let idx = choose|k: int| 0 <= k < next_prefix.len() && next_prefix[k] == x;
                        if idx < prev_prefix.len() {
                            assert(prev_prefix[idx] == x);
                            assert(prev_prefix.to_set().contains(x));
                        } else {
                            assert(next_prefix[idx] == u);
                        }
                    }
                    if prev_prefix.to_set().contains(x) {
                        let idx = choose|k: int| 0 <= k < prev_prefix.len() && prev_prefix[k] == x;
                        assert(next_prefix[idx] == x);
                        assert(next_prefix.to_set().contains(x));
                    }
                    if x == u {
                        assert(next_prefix[prev_prefix.len() as int] == u);
                        assert(next_prefix.to_set().contains(u));
                    }
                }
            }
            assert(!prev_prefix.to_set().contains(u)) by {
                if prev_prefix.to_set().contains(u) {
                    let j = choose|j: int| 0 <= j < prev_prefix.len() && prev_prefix[j] == u;
                    assert(self.groups@[g_idx as int].members@[j] == u);
                    assert(j < (i as int));
                    assert(unique_u64(self.groups@[g_idx as int].members@));
                    assert(self.groups@[g_idx as int].members@[j]
                        != self.groups@[g_idx as int].members@[i as int]);
                }
            }
            if selected {
                let ghost old_res = res@;
                assert(!old_res.to_set().contains(u));
                res.push(u);
                assert(res@.to_set() =~= old_res.to_set().insert(u)) by {
                    assert forall|x: UserId|
                        res@.to_set().contains(x) == old_res.to_set().insert(u).contains(x)
                    by {
                        if res@.to_set().contains(x) {
                            let idx = choose|k: int| 0 <= k < res@.len() && res@[k] == x;
                            if idx < old_res.len() {
                                assert(old_res[idx] == x);
                                assert(old_res.to_set().contains(x));
                            } else {
                                assert(res@[idx] == u);
                            }
                        }
                        if old_res.to_set().contains(x) {
                            let idx = choose|k: int| 0 <= k < old_res.len() && old_res[k] == x;
                            assert(res@[idx] == x);
                            assert(res@.to_set().contains(x));
                        }
                        if x == u {
                            assert(res@[old_res.len() as int] == u);
                            assert(res@.to_set().contains(u));
                        }
                    }
                }
                assert(unique_u64(res@)) by {
                    assert forall|a: int, b: int|
                        0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                        implies res@[a] != res@[b]
                    by {
                        if a == old_res.len() {
                            assert(res@[b] == old_res[b]);
                            assert(old_res.to_set().contains(old_res[b]));
                            assert(old_res[b] != u);
                        } else if b == old_res.len() {
                            assert(res@[a] == old_res[a]);
                            assert(old_res.to_set().contains(old_res[a]));
                            assert(old_res[a] != u);
                        }
                    }
                }
                assert forall|x: UserId|
                    res@.to_set().contains(x) <==> (
                        next_prefix.to_set().contains(x)
                            && mail_recipients_for_present_event(self@, actor, present_id, kind)
                                .contains(x)
                    )
                by {
                    assert(res@.to_set().contains(x) <==> (old_res.to_set().contains(x) || x == u));
                    assert(next_prefix.to_set().contains(x)
                        <==> (prev_prefix.to_set().contains(x) || x == u));
                }
            } else {
                assert forall|x: UserId|
                    res@.to_set().contains(x) <==> (
                        next_prefix.to_set().contains(x)
                            && mail_recipients_for_present_event(self@, actor, present_id, kind)
                                .contains(x)
                    )
                by {
                    assert(next_prefix.to_set().contains(x)
                        <==> (prev_prefix.to_set().contains(x) || x == u));
                }
            }
            i += 1;
        }
        assert(self.groups@[g_idx as int].members@.subrange(0, members_len as int)
            =~= self.groups@[g_idx as int].members@);
        assert(res@.to_set() =~= mail_recipients_for_present_event(self@, actor, present_id, kind))
        by {
            assert forall|u: UserId|
                res@.to_set().contains(u)
                    == mail_recipients_for_present_event(self@, actor, present_id, kind).contains(u)
            by {
                if mail_recipients_for_present_event(self@, actor, present_id, kind).contains(u) {
                    assert(self@.groups[group_id].members.contains(u));
                    assert(self.groups@[g_idx as int].members@.to_set().contains(u));
                }
            }
        }
        assert forall|k: int|
            0 <= k < res@.len()
            implies mail_recipients_for_present_event(self@, actor, present_id, kind)
                .contains(res@[k])
        by {
            assert(res@.to_set().contains(res@[k]));
        }
        res
    }

    /// Executable delivery log emitter for present-scoped automatic emails,
    /// refined 1-to-1 against `emit_present_event_mail_logs`.
    pub fn exec_emit_present_event_mail_logs(
        &self,
        actor: UserId,
        present_id: PresentId,
        kind: MailEventKind,
    ) -> (res: Vec<MailDeliveryLogEntry>)
        requires
            self.exec_wf(),
        ensures
            forall|i: int|
                0 <= i < res@.len() ==> {
                    let e = #[trigger] res@[i];
                    &&& mail_recipients_for_present_event(self@, actor, present_id, kind)
                        .contains(e.owner)
                    &&& e.owner != actor
                    &&& e.kind == kind
                    &&& e.subject_present == Some(present_id)
                },
            forall|g_idx: int|
                0 <= g_idx < self.groups@.len()
                    && self@.presents.contains_key(present_id)
                    && self.groups@[g_idx].id == self@.presents[present_id].group_id
                    ==> res@ == emit_present_event_mail_logs(
                        self@,
                        actor,
                        present_id,
                        kind,
                        self.groups@[g_idx].members@,
                    ),
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return Vec::new(),
        };
        let group_id = self.presents[p_idx].group_id;
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Vec::new(),
        };
        let reveals = exec_kind_reveals_claim_info(kind);
        let mut res: Vec<MailDeliveryLogEntry> = Vec::new();
        let mut i: usize = 0;
        let members_len = self.groups[g_idx].members.len();
        while i < members_len
            invariant
                0 <= i <= members_len,
                members_len == self.groups@[g_idx as int].members@.len(),
                self.exec_wf(),
                (p_idx as int) < self.presents@.len(),
                self.presents@[p_idx as int].id == present_id,
                self@.presents.contains_key(present_id),
                self@.presents[present_id] == self.presents@[p_idx as int]@,
                (g_idx as int) < self.groups@.len(),
                self.groups@[g_idx as int].id == group_id,
                group_id == self.presents@[p_idx as int].group_id,
                self@.groups.contains_key(group_id),
                self@.groups[group_id] == self.groups@[g_idx as int]@,
                reveals == kind_reveals_claim_info(kind),
                res@ == emit_present_event_mail_logs(
                    self@,
                    actor,
                    present_id,
                    kind,
                    self.groups@[g_idx as int].members@.subrange(0, i as int),
                ),
            decreases members_len - i,
        {
            let u = self.groups[g_idx].members[i];
            assert(self.groups@[g_idx as int].members@[i as int] == u);
            assert(self@.groups[group_id].members.contains(u));
            let selected = self.exec_is_mail_recipient_for_present_event(
                actor,
                present_id,
                p_idx,
                g_idx,
                kind,
                u,
            );
            let ghost next_prefix =
                self.groups@[g_idx as int].members@.subrange(0, (i + 1) as int);
            assert(next_prefix.drop_last()
                =~= self.groups@[g_idx as int].members@.subrange(0, i as int));
            assert(next_prefix.last() == u);
            if selected {
                res.push(MailDeliveryLogEntry {
                    owner: u,
                    group_id,
                    kind,
                    reveals_claim_info: reveals,
                    subject_present: Some(present_id),
                });
            }
            i += 1;
        }
        assert(self.groups@[g_idx as int].members@.subrange(0, members_len as int)
            =~= self.groups@[g_idx as int].members@);
        proof {
            lemma_emit_present_event_mail_logs_owners_in_recipients(
                self@,
                actor,
                present_id,
                kind,
                self.groups@[g_idx as int].members@,
            );
            assert forall|other_g: int|
                0 <= other_g < self.groups@.len() && self.groups@[other_g].id == group_id
                implies other_g == (g_idx as int)
            by {
                assert(unique_group_ids(self.groups@));
            }
        }
        res
    }

    fn vec_remove_u64(v: &Vec<u64>, target: u64) -> (res: Vec<u64>)
        ensures
            res@.to_set() =~= v@.to_set().remove(target),
    {
        let mut res: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        while i < v.len()
            invariant
                0 <= i <= v.len(),
                res@.to_set() =~= v@.subrange(0, i as int).to_set().remove(target),
            decreases v.len() - i,
        {
            let x = v[i];
            let ghost prev_sub = v@.subrange(0, i as int);
            let ghost next_sub = v@.subrange(0, (i + 1) as int);
            assert(next_sub =~= prev_sub.push(x));
            proof {
                lemma_seq_push_to_set(prev_sub, x);
            }
            if x != target {
                let ghost old_res = res@;
                res.push(x);
                proof {
                    lemma_seq_push_to_set(old_res, x);
                    assert(res@.to_set() =~= next_sub.to_set().remove(target));
                }
            } else {
                proof {
                    assert(res@.to_set() =~= next_sub.to_set().remove(target));
                }
            }
            i += 1;
        }
        assert(v@.subrange(0, v.len() as int) =~= v@);
        res
    }

    fn is_group_admin_exec(&self, g_idx: usize, user: UserId) -> (res: bool)
        requires
            (g_idx as int) < self.groups@.len(),
        ensures
            res == is_group_admin(self.groups@[g_idx as int]@, user),
    {
        Self::vec_contains_u64(&self.groups[g_idx].members, user)
            && Self::vec_contains_u64(&self.groups[g_idx].admins, user)
    }

    fn can_reveal_own_claims_exec(&self, g_idx: usize, user: UserId) -> (res: bool)
        requires
            (g_idx as int) < self.groups@.len(),
        ensures
            res == can_reveal_own_claims(self.groups@[g_idx as int]@, user),
    {
        self.is_group_admin_exec(g_idx, user)
            && Self::vec_contains_u64(&self.groups[g_idx].admin_reveal_own_claims, user)
    }

    /// Executable checked `set_member_admin` refined 1-to-1 against `set_member_admin`.
    /// Promoting never auto-enables reveal; demoting atomically clears `admins` AND
    /// `admin_reveal_own_claims` and never permits demoting `created_by`.
    pub fn exec_set_member_admin(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        target: UserId,
        make_admin: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == set_member_admin(old(self)@, actor, group_id, target, make_admin)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == set_member_admin(old(self)@, actor, group_id, target, make_admin)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.is_group_admin_exec(g_idx, actor) {
            return Err(ProtocolError::Forbidden);
        }
        if !Self::vec_contains_u64(&self.groups[g_idx].members, target) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !make_admin && target == self.groups[g_idx].created_by {
            return Err(ProtocolError::Forbidden);
        }
        let ghost old_gs = self.groups@;
        let ghost old_admins = self.groups@[g_idx as int].admins@;
        let mut g = self.groups[g_idx].clone();
        if make_admin {
            if !Self::vec_contains_u64(&g.admins, target) {
                g.admins.push(target);
                proof {
                    lemma_seq_push_to_set(old_admins, target);
                }
            } else {
                proof {
                    assert(old_admins.to_set().insert(target) =~= old_admins.to_set());
                }
            }
        } else {
            g.admins = Self::vec_remove_u64(&g.admins, target);
            g.admin_reveal_own_claims = Self::vec_remove_u64(&g.admin_reveal_own_claims, target);
        }
        self.groups.set(g_idx, g);
        proof {
            lemma_groups_to_map_update(old_gs, g_idx as int, self.groups@[g_idx as int]);
            assert(unique_group_members(self.groups@)) by {
                assert forall|i: int| 0 <= i < self.groups@.len()
                    implies unique_u64(#[trigger] self.groups@[i].members@)
                by {
                    if i != g_idx as int {
                        assert(self.groups@[i] == old_gs[i]);
                    } else {
                        assert(self.groups@[i].members@ == old_gs[i].members@);
                    }
                }
            }
            assert(self@.groups
                =~= set_member_admin(old(self)@, actor, group_id, target, make_admin)
                    .unwrap()
                    .groups);
            assert(self@
                == set_member_admin(old(self)@, actor, group_id, target, make_admin).unwrap());
            lemma_set_member_admin_preserves_wf(old(self)@, actor, group_id, target, make_admin);
        }
        Ok(())
    }

    /// Executable checked `set_admin_reveal_own_claims` refined 1-to-1 against spec.
    pub fn exec_set_admin_reveal_own_claims(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        reveal: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == set_admin_reveal_own_claims(old(self)@, actor, group_id, reveal)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == set_admin_reveal_own_claims(old(self)@, actor, group_id, reveal)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.is_group_admin_exec(g_idx, actor) {
            return Err(ProtocolError::Forbidden);
        }
        let ghost old_gs = self.groups@;
        let ghost old_reveal = self.groups@[g_idx as int].admin_reveal_own_claims@;
        let mut g = self.groups[g_idx].clone();
        if reveal {
            if !Self::vec_contains_u64(&g.admin_reveal_own_claims, actor) {
                g.admin_reveal_own_claims.push(actor);
                proof {
                    lemma_seq_push_to_set(old_reveal, actor);
                }
            } else {
                proof {
                    assert(old_reveal.to_set().insert(actor) =~= old_reveal.to_set());
                }
            }
        } else {
            g.admin_reveal_own_claims = Self::vec_remove_u64(&g.admin_reveal_own_claims, actor);
        }
        self.groups.set(g_idx, g);
        proof {
            lemma_groups_to_map_update(old_gs, g_idx as int, self.groups@[g_idx as int]);
            assert(unique_group_members(self.groups@)) by {
                assert forall|i: int| 0 <= i < self.groups@.len()
                    implies unique_u64(#[trigger] self.groups@[i].members@)
                by {
                    if i != g_idx as int {
                        assert(self.groups@[i] == old_gs[i]);
                    } else {
                        assert(self.groups@[i].members@ == old_gs[i].members@);
                    }
                }
            }
            assert(self@.groups
                =~= set_admin_reveal_own_claims(old(self)@, actor, group_id, reveal)
                    .unwrap()
                    .groups);
            assert(self@
                == set_admin_reveal_own_claims(old(self)@, actor, group_id, reveal).unwrap());
            lemma_set_admin_reveal_own_claims_preserves_wf(old(self)@, actor, group_id, reveal);
        }
        Ok(())
    }

    /// Executable checked `admin_add_member` refined 1-to-1 against `admin_add_member`.
    pub fn exec_admin_add_member(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        new_member: UserId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == admin_add_member(old(self)@, actor, group_id, new_member)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == admin_add_member(old(self)@, actor, group_id, new_member)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.is_group_admin_exec(g_idx, actor) {
            return Err(ProtocolError::Forbidden);
        }
        if Self::vec_contains_u64(&self.groups[g_idx].members, new_member) {
            proof {
                let old_g = self@.groups[group_id];
                assert(old_g.members.contains(new_member));
                assert(old_g.members.insert(new_member) =~= old_g.members);
                assert(self@.groups
                    =~= admin_add_member(old(self)@, actor, group_id, new_member).unwrap().groups);
                assert(self@ == admin_add_member(old(self)@, actor, group_id, new_member).unwrap());
            }
            return Ok(());
        }
        let ghost old_gs = self.groups@;
        let ghost old_members = self.groups@[g_idx as int].members@;
        let mut g = self.groups[g_idx].clone();
        g.members.push(new_member);
        self.groups.set(g_idx, g);
        proof {
            lemma_seq_push_to_set(old_members, new_member);
            lemma_groups_to_map_update(old_gs, g_idx as int, self.groups@[g_idx as int]);
            assert(unique_group_members(self.groups@)) by {
                assert forall|i: int| 0 <= i < self.groups@.len()
                    implies unique_u64(#[trigger] self.groups@[i].members@)
                by {
                    if i != g_idx as int {
                        assert(self.groups@[i] == old_gs[i]);
                    } else {
                        let nm = self.groups@[g_idx as int].members@;
                        assert(nm =~= old_members.push(new_member));
                        assert(unique_u64(old_members));
                        assert(!old_members.to_set().contains(new_member));
                        assert forall|a: int, b: int|
                            0 <= a < nm.len() && 0 <= b < nm.len() && a != b
                            implies nm[a] != nm[b]
                        by {
                            if a < old_members.len() && b < old_members.len() {
                                assert(nm[a] == old_members[a]);
                                assert(nm[b] == old_members[b]);
                            } else if a < old_members.len() {
                                assert(nm[a] == old_members[a]);
                                assert(old_members.to_set().contains(old_members[a]));
                                assert(nm[b] == new_member);
                            } else {
                                assert(nm[b] == old_members[b]);
                                assert(old_members.to_set().contains(old_members[b]));
                                assert(nm[a] == new_member);
                            }
                        }
                    }
                }
            }
            assert(self@.groups
                =~= admin_add_member(old(self)@, actor, group_id, new_member).unwrap().groups);
            assert(self@ == admin_add_member(old(self)@, actor, group_id, new_member).unwrap());
            lemma_admin_add_member_preserves_wf(old(self)@, actor, group_id, new_member);
        }
        Ok(())
    }

    /// Executable checked `admin_add_present_for_member` refined 1-to-1 against spec.
    pub fn exec_admin_add_present_for_member(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        group_id: GroupId,
        target_user: UserId,
        content_id: ContentId,
        price_cents: Option<u64>,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@)
                        == admin_add_present_for_member(
                            old(self)@,
                            actor,
                            present_id,
                            group_id,
                            target_user,
                            content_id,
                            opt_u64_to_nat(price_cents),
                        )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e)
                        == admin_add_present_for_member(
                            old(self)@,
                            actor,
                            present_id,
                            group_id,
                            target_user,
                            content_id,
                            opt_u64_to_nat(price_cents),
                        )
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if !self.is_group_admin_exec(g_idx, actor) {
            return Err(ProtocolError::Forbidden);
        }
        if !Self::vec_contains_u64(&self.groups[g_idx].members, target_user) {
            return Err(ProtocolError::TargetNotInGroup);
        }
        if self.find_present_idx(present_id).is_some() {
            return Err(ProtocolError::PresentAlreadyExists);
        }
        if !Self::valid_price_exec(price_cents) {
            return Err(ProtocolError::PriceExceedsMax);
        }
        let new_present = ExecPresent {
            id: present_id,
            group_id,
            target: RecipientTarget::AccountUser(target_user),
            created_by: actor,
            content_id,
            price_cents,
            claimed_by: None,
            purchased: false,
        };
        let ghost old_ps = self.presents@;
        self.presents.push(new_present);
        proof {
            assert(self.presents@.drop_last() =~= old_ps);
            assert(unique_present_ids(self.presents@)) by {
                assert forall|i: int, j: int|
                    0 <= i < self.presents@.len() && 0 <= j < self.presents@.len() && i != j
                    implies self.presents@[i].id != self.presents@[j].id
                by {
                    if i < old_ps.len() && j < old_ps.len() {
                        assert(old_ps[i].id != old_ps[j].id);
                    } else if i < old_ps.len() {
                        lemma_presents_to_map_lookup(old_ps, present_id);
                        assert(old_ps[i].id != present_id);
                    } else {
                        lemma_presents_to_map_lookup(old_ps, present_id);
                        assert(old_ps[j].id != present_id);
                    }
                }
            }
            assert(self@
                == admin_add_present_for_member(
                    old(self)@,
                    actor,
                    present_id,
                    group_id,
                    target_user,
                    content_id,
                    opt_u64_to_nat(price_cents),
                ).unwrap());
            lemma_admin_add_present_for_member_preserves_wf(
                old(self)@,
                actor,
                present_id,
                group_id,
                target_user,
                content_id,
                opt_u64_to_nat(price_cents),
            );
        }
        Ok(())
    }

    /// Executable checked My-Wishlist projection refined 1-to-1 against `project_my_wishlist_item`.
    pub fn exec_project_my_wishlist_item(
        &self,
        viewer: UserId,
        present_id: PresentId,
    ) -> (res: Option<RecipientWishlistItemView>)
        requires
            self.exec_wf(),
        ensures
            res == project_my_wishlist_item(self@, viewer, present_id),
    {
        let p_idx = match self.find_present_idx(present_id) {
            Some(idx) => idx,
            None => return None,
        };
        let p = self.presents[p_idx];
        let g_idx = match self.find_group_idx(p.group_id) {
            Some(idx) => idx,
            None => return None,
        };
        if !Self::vec_contains_u64(&self.groups[g_idx].members, viewer) {
            return None;
        }
        if !self.is_recipient_exec(p, viewer) {
            return None;
        }
        if self.can_reveal_own_claims_exec(g_idx, viewer) {
            Some(RecipientWishlistItemView {
                present_id,
                revealed_claimed_by: p.claimed_by,
                revealed_purchased: Some(p.purchased),
            })
        } else {
            Some(RecipientWishlistItemView {
                present_id,
                revealed_claimed_by: None,
                revealed_purchased: None,
            })
        }
    }

    // ------------------------------------------------------------------------
    // Multi-Country Compliance Executable Refinements (PR #8)
    // ------------------------------------------------------------------------

    fn find_consent_idx(&self, user_id: UserId) -> (res: Option<usize>)
        requires
            unique_consent_users(self.consents@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.consents@.len()
                    &&& self.consents@[idx as int].user_id == user_id
                    &&& self@.consents.contains_key(user_id)
                    &&& self@.consents[user_id] == self.consents@[idx as int].record@
                }
                None => !self@.consents.contains_key(user_id),
            },
    {
        let mut i: usize = 0;
        while i < self.consents.len()
            invariant
                0 <= i <= self.consents.len(),
                unique_consent_users(self.consents@),
                forall|j: int| 0 <= j < i ==> self.consents@[j].user_id != user_id,
            decreases self.consents.len() - i,
        {
            if self.consents[i].user_id == user_id {
                proof {
                    lemma_consents_to_map_lookup(self.consents@, user_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_consents_to_map_lookup(self.consents@, user_id);
        }
        None
    }

    /// Executable checked `record_consent` refining `record_consent` 1-to-1 with 180-day TTL
    /// and unconditional GPC suppression.
    pub fn exec_record_consent(
        &mut self,
        actor: UserId,
        req_preferences: bool,
        req_external_media: bool,
        gpc_signal: bool,
        now: u64,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
            now <= u64::MAX - CONSENT_TTL_SECONDS,
        ensures
            final(self).exec_wf(),
            res.is_ok(),
            Ok(final(self)@) == record_consent(
                old(self)@,
                actor,
                req_preferences,
                req_external_media,
                gpc_signal,
                now as nat,
            ),
    {
        let expires_at = now + CONSENT_TTL_SECONDS;
        let record = if gpc_signal {
            ExecConsentRecord {
                necessary: true,
                preferences: false,
                external_media: false,
                gpc_applied: true,
                expires_at,
            }
        } else {
            ExecConsentRecord {
                necessary: true,
                preferences: req_preferences,
                external_media: req_external_media,
                gpc_applied: false,
                expires_at,
            }
        };
        let entry = ExecConsentEntry { user_id: actor, record };
        let ghost old_cs = self.consents@;
        match self.find_consent_idx(actor) {
            Some(idx) => {
                self.consents.set(idx, entry);
                proof {
                    lemma_consents_to_map_update(old_cs, idx as int, entry);
                }
            }
            None => {
                self.consents.push(entry);
                proof {
                    reveal(unique_consent_users);
                    assert(self.consents@.drop_last() =~= old_cs);
                    assert(unique_consent_users(self.consents@)) by {
                        assert forall|i: int, j: int|
                            0 <= i < self.consents@.len()
                                && 0 <= j < self.consents@.len()
                                && i != j
                            implies self.consents@[i].user_id != self.consents@[j].user_id
                        by {
                            if i < old_cs.len() && j < old_cs.len() {
                                assert(old_cs[i].user_id != old_cs[j].user_id);
                            } else if i < old_cs.len() {
                                lemma_consents_to_map_lookup(old_cs, actor);
                                assert(old_cs[i].user_id != actor);
                            } else {
                                lemma_consents_to_map_lookup(old_cs, actor);
                                assert(old_cs[j].user_id != actor);
                            }
                        }
                    }
                }
            }
        }
        proof {
            let spec_next = record_consent(
                old(self)@,
                actor,
                req_preferences,
                req_external_media,
                gpc_signal,
                now as nat,
            ).unwrap();
            assert(self@.consents =~= spec_next.consents);
            assert(self@ == spec_next);
            lemma_record_consent_preserves_wf(
                old(self)@,
                actor,
                req_preferences,
                req_external_media,
                gpc_signal,
                now as nat,
            );
        }
        Ok(())
    }

    /// Executable evaluation of effective consent at timestamp `now`, refining `effective_consent`.
    pub fn exec_effective_consent(&self, user_id: UserId, now: u64) -> (res: ExecConsentRecord)
        requires
            self.exec_wf(),
        ensures
            res@ == effective_consent(self@, user_id, now as nat),
    {
        match self.find_consent_idx(user_id) {
            Some(idx) => {
                let rec = self.consents[idx].record;
                if now >= rec.expires_at {
                    exec_default_consent()
                } else {
                    rec
                }
            }
            None => exec_default_consent(),
        }
    }

    /// Executable check of whether external media is permitted at `now`,
    /// refining `consent_allows_external_media`.
    pub fn exec_consent_allows_external_media(&self, user_id: UserId, now: u64) -> (res: bool)
        requires
            self.exec_wf(),
        ensures
            res == consent_allows_external_media(self@, user_id, now as nat),
    {
        self.exec_effective_consent(user_id, now).external_media
    }

    /// Executable check of whether preference cookies/storage are permitted at `now`,
    /// refining `consent_allows_preferences`.
    pub fn exec_consent_allows_preferences(&self, user_id: UserId, now: u64) -> (res: bool)
        requires
            self.exec_wf(),
        ensures
            res == consent_allows_preferences(self@, user_id, now as nat),
    {
        self.exec_effective_consent(user_id, now).preferences
    }

    fn export_group_memberships_for_user(
        &self,
        actor: UserId,
    ) -> (res: Vec<ExportedGroupMembership>)
        requires
            self.exec_wf(),
        ensures
            unique_exported_membership_ids(res@),
            exported_memberships_to_map(res@) =~= export_user_data(self@, actor).group_memberships,
    {
        let mut res: Vec<ExportedGroupMembership> = Vec::new();
        let ghost mut src: Seq<int> = Seq::empty();
        let mut i: usize = 0;
        while i < self.groups.len()
            invariant
                0 <= i <= self.groups.len(),
                self.exec_wf(),
                unique_exported_membership_ids(res@),
                src.len() == res@.len(),
                forall|k: int|
                    0 <= k < res@.len() ==> {
                        let j = #[trigger] src[k];
                        0 <= j < i && self.groups@[j].id == res@[k].group_id
                            && self.groups@[j]@.members.contains(actor)
                            && res@[k] == ExportedGroupMembership {
                                group_id: self.groups@[j].id,
                                is_creator: self.groups@[j].created_by == actor,
                                is_admin: is_group_admin(self.groups@[j]@, actor),
                                reveal_own_claims_enabled: can_reveal_own_claims(
                                    self.groups@[j]@,
                                    actor,
                                ),
                            }
                    },
                forall|j: int|
                    0 <= j < i && self.groups@[j]@.members.contains(actor)
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].group_id == self.groups@[j].id),
            decreases self.groups.len() - i,
        {
            if Self::vec_contains_u64(&self.groups[i].members, actor) {
                let is_creator = self.groups[i].created_by == actor;
                let is_admin = self.is_group_admin_exec(i, actor);
                let reveal_own_claims_enabled = self.can_reveal_own_claims_exec(i, actor);
                let entry = ExportedGroupMembership {
                    group_id: self.groups[i].id,
                    is_creator,
                    is_admin,
                    reveal_own_claims_enabled,
                };
                let ghost old_res = res@;
                let ghost old_src = src;
                res.push(entry);
                proof {
                    src = old_src.push(i as int);
                    assert(unique_exported_membership_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].group_id != res@[b].group_id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = old_src[a];
                                assert(ja != i as int);
                                assert(self.groups@[ja].id != self.groups@[i as int].id);
                            } else {
                                let jb = old_src[b];
                                assert(jb != i as int);
                                assert(self.groups@[jb].id != self.groups@[i as int].id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && self.groups@[j]@.members.contains(actor)
                    implies (exists|k: int|
                        0 <= k < res@.len() && res@[k].group_id == self.groups@[j].id)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len()
                                    && old_res[k].group_id == self.groups@[j].id;
                            assert(0 <= k < res@.len() && res@[k].group_id == self.groups@[j].id);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len()
                                && res@[k].group_id == self.groups@[i as int].id);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(export_user_data);
            let m1 = exported_memberships_to_map(res@);
            let m2 = export_user_data(self@, actor).group_memberships;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|g_id: GroupId| m1.contains_key(g_id) == m2.contains_key(g_id) by {
                    lemma_exported_memberships_to_map_lookup(res@, g_id);
                    lemma_groups_to_map_lookup(self.groups@, g_id);
                    if m1.contains_key(g_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].group_id == g_id;
                        let j = src[k];
                        assert(self@.groups.contains_key(g_id));
                        assert(self@.groups[g_id] == self.groups@[j]@);
                    }
                    if m2.contains_key(g_id) {
                        let j = choose|j: int|
                            0 <= j < self.groups@.len() && self.groups@[j].id == g_id;
                        assert(self@.groups[g_id] == self.groups@[j]@);
                        assert(self.groups@[j]@.members.contains(actor));
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].group_id == self.groups@[j].id;
                        assert(res@[k].group_id == g_id);
                    }
                }
            }
            assert forall|g_id: GroupId| m1.contains_key(g_id) implies m1[g_id] == m2[g_id] by {
                lemma_exported_memberships_to_map_lookup(res@, g_id);
                lemma_groups_to_map_lookup(self.groups@, g_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].group_id == g_id;
                let j = src[k];
                assert(self.groups@[j].id == g_id);
                assert(self@.groups[g_id] == self.groups@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn export_private_budgets_for_user(&self, actor: UserId) -> (res: Vec<ExecBudgetRecord>)
        requires
            self.exec_wf(),
        ensures
            unique_exported_budget_group_ids(res@),
            exported_budgets_to_map(res@) =~= export_user_data(self@, actor).private_budgets,
    {
        let mut res: Vec<ExecBudgetRecord> = Vec::new();
        let mut i: usize = 0;
        while i < self.budgets.len()
            invariant
                0 <= i <= self.budgets.len(),
                self.exec_wf(),
                unique_exported_budget_group_ids(res@),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int|
                        0 <= j < i && self.budgets@[j].owner == actor
                            && rk.group_id == self.budgets@[j].group_id
                            && rk.owner == self.budgets@[j].owner
                            && rk@ == self.budgets@[j]@
                },
                forall|j: int|
                    0 <= j < i && self.budgets@[j].owner == actor
                        ==> (exists|k: int|
                            0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k]@ == self.budgets@[j]@),
            decreases self.budgets.len() - i,
        {
            if self.budgets[i].owner == actor {
                let b = ExecBudgetRecord {
                    group_id: self.budgets[i].group_id,
                    owner: self.budgets[i].owner,
                    total_budget: self.budgets[i].total_budget,
                    subgroup_budgets: self.budgets[i].subgroup_budgets.clone(),
                };
                let ghost old_res = res@;
                res.push(b);
                proof {
                    assert(res@[old_res.len() as int].group_id == self.budgets@[i as int].group_id);
                    assert(res@[old_res.len() as int].owner == self.budgets@[i as int].owner);
                    assert(res@[old_res.len() as int]@ == self.budgets@[i as int]@);
                    assert(unique_exported_budget_group_ids(res@)) by {
                        assert forall|a: int, c: int|
                            0 <= a < res@.len() && 0 <= c < res@.len() && a != c
                            implies res@[a].group_id != res@[c].group_id
                        by {
                            if a < old_res.len() && c < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[c] == old_res[c]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int|
                                    0 <= j < i && self.budgets@[j].owner == actor
                                        && old_res[a].group_id == self.budgets@[j].group_id
                                        && old_res[a].owner == self.budgets@[j].owner
                                        && old_res[a]@ == self.budgets@[j]@;
                                assert(ja != i as int);
                                assert((self.budgets@[ja].group_id, self.budgets@[ja].owner)
                                    != (self.budgets@[i as int].group_id, self.budgets@[i as int].owner));
                            } else {
                                let jc = choose|j: int|
                                    0 <= j < i && self.budgets@[j].owner == actor
                                        && old_res[c].group_id == self.budgets@[j].group_id
                                        && old_res[c].owner == self.budgets@[j].owner
                                        && old_res[c]@ == self.budgets@[j]@;
                                assert(jc != i as int);
                                assert((self.budgets@[jc].group_id, self.budgets@[jc].owner)
                                    != (self.budgets@[i as int].group_id, self.budgets@[i as int].owner));
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < res@.len() implies {
                        let rk = #[trigger] res@[k];
                        exists|j: int|
                            0 <= j < (i + 1) as int && self.budgets@[j].owner == actor
                                && rk.group_id == self.budgets@[j].group_id
                                && rk.owner == self.budgets@[j].owner
                                && rk@ == self.budgets@[j]@
                    } by {
                        if k < old_res.len() {
                            let j = choose|j: int|
                                0 <= j < i && self.budgets@[j].owner == actor
                                    && old_res[k].group_id == self.budgets@[j].group_id
                                    && old_res[k].owner == self.budgets@[j].owner
                                    && old_res[k]@ == self.budgets@[j]@;
                            assert(0 <= j < (i + 1) as int);
                            assert(res@[k] == old_res[k]);
                        } else {
                            assert(0 <= (i as int) < (i + 1) as int);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && self.budgets@[j].owner == actor
                    implies (exists|k: int|
                        0 <= k < res@.len()
                            && res@[k].group_id == self.budgets@[j].group_id
                            && res@[k]@ == self.budgets@[j]@)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len()
                                    && old_res[k].group_id == self.budgets@[j].group_id
                                    && old_res[k]@ == self.budgets@[j]@;
                            assert(0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k]@ == self.budgets@[j]@);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[i as int].group_id
                                && res@[k]@ == self.budgets@[i as int]@);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(export_user_data);
            let m1 = exported_budgets_to_map(res@);
            let m2 = export_user_data(self@, actor).private_budgets;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|g_id: GroupId| m1.contains_key(g_id) == m2.contains_key(g_id) by {
                    lemma_exported_budgets_to_map_lookup(res@, g_id);
                    lemma_budgets_to_map_lookup(self.budgets@, (g_id, actor));
                    if m1.contains_key(g_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].group_id == g_id;
                        let j = choose|j: int|
                            0 <= j < self.budgets@.len() && self.budgets@[j].owner == actor
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k].owner == self.budgets@[j].owner
                                && res@[k]@ == self.budgets@[j]@;
                        assert(self@.budgets.contains_key((g_id, actor)));
                        assert(self@.groups.contains_key(g_id));
                        assert(self@.groups[g_id].members.contains(actor));
                        assert(view_budget(self@, g_id, actor, actor).is_some());
                    }
                    if m2.contains_key(g_id) {
                        assert(self@.budgets.contains_key((g_id, actor)));
                        let j = choose|j: int|
                            0 <= j < self.budgets@.len() && self.budgets@[j].group_id == g_id
                                && self.budgets@[j].owner == actor;
                        let k = choose|k: int|
                            0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k]@ == self.budgets@[j]@;
                        assert(res@[k].group_id == g_id);
                    }
                }
            }
            assert forall|g_id: GroupId| m1.contains_key(g_id) implies m1[g_id] == m2[g_id] by {
                lemma_exported_budgets_to_map_lookup(res@, g_id);
                lemma_budgets_to_map_lookup(self.budgets@, (g_id, actor));
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].group_id == g_id;
                let j = choose|j: int|
                    0 <= j < self.budgets@.len() && self.budgets@[j].owner == actor
                        && res@[k].group_id == self.budgets@[j].group_id
                        && res@[k].owner == self.budgets@[j].owner
                        && res@[k]@ == self.budgets@[j]@;
                assert(self@.budgets[(g_id, actor)] == self.budgets@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn export_own_claims_for_user(&self, actor: UserId) -> (res: Vec<ExecPresentView>)
        requires
            self.exec_wf(),
        ensures
            unique_present_view_ids(res@),
            present_views_to_map(res@) =~= export_user_data(self@, actor).own_claims,
    {
        let mut res: Vec<ExecPresentView> = Vec::new();
        let mut i: usize = 0;
        while i < self.presents.len()
            invariant
                0 <= i <= self.presents.len(),
                self.exec_wf(),
                unique_present_view_ids(res@),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int|
                        0 <= j < i && self.presents@[j].id == rk.id
                            && self.presents@[j].claimed_by == Some(actor)
                            && project_present(self@, self.presents@[j].id, actor) == Some(rk@)
                },
                forall|j: int|
                    0 <= j < i && self.presents@[j].claimed_by == Some(actor)
                        && project_present(self@, self.presents@[j].id, actor).is_some()
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id),
            decreases self.presents.len() - i,
        {
            let p = self.presents[i];
            let claimed_by_actor = match p.claimed_by {
                Some(u) => u == actor,
                None => false,
            };
            if claimed_by_actor {
                if let Some(view) = self.project_present(p.id, actor) {
                    let ghost old_res = res@;
                    res.push(view);
                    proof {
                        lemma_presents_to_map_lookup(self.presents@, p.id);
                        assert(view.id == p.id);
                        assert(unique_present_view_ids(res@)) by {
                            assert forall|a: int, b: int|
                                0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                                implies res@[a].id != res@[b].id
                            by {
                                if a < old_res.len() && b < old_res.len() {
                                    assert(res@[a] == old_res[a]);
                                    assert(res@[b] == old_res[b]);
                                } else if a < old_res.len() {
                                    let ja = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[a].id;
                                    assert(ja != i as int);
                                    assert(self.presents@[ja].id != self.presents@[i as int].id);
                                } else {
                                    let jb = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[b].id;
                                    assert(jb != i as int);
                                    assert(self.presents@[jb].id != self.presents@[i as int].id);
                                }
                            }
                        }
                        assert forall|k: int| 0 <= k < res@.len() implies {
                            let rk = #[trigger] res@[k];
                            exists|j: int|
                                0 <= j < (i + 1) as int && self.presents@[j].id == rk.id
                                    && self.presents@[j].claimed_by == Some(actor)
                                    && project_present(self@, self.presents@[j].id, actor) == Some(rk@)
                        } by {
                            if k < old_res.len() {
                                let j = choose|j: int|
                                    0 <= j < i && self.presents@[j].id == old_res[k].id
                                        && self.presents@[j].claimed_by == Some(actor)
                                        && project_present(self@, self.presents@[j].id, actor)
                                            == Some(old_res[k]@);
                                assert(0 <= j < (i + 1) as int);
                                assert(res@[k] == old_res[k]);
                            } else {
                                assert(0 <= (i as int) < (i + 1) as int);
                            }
                        }
                        assert forall|j: int|
                            0 <= j < (i + 1) as int && self.presents@[j].claimed_by == Some(actor)
                                && project_present(self@, self.presents@[j].id, actor).is_some()
                        implies (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id)
                        by {
                            if j < i as int {
                                let k = choose|k: int|
                                    0 <= k < old_res.len() && old_res[k].id == self.presents@[j].id;
                                assert(0 <= k < res@.len() && res@[k].id == self.presents@[j].id);
                            } else {
                                let k = old_res.len() as int;
                                assert(0 <= k < res@.len()
                                    && res@[k].id == self.presents@[i as int].id);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(export_user_data);
            let m1 = present_views_to_map(res@);
            let m2 = export_user_data(self@, actor).own_claims;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|p_id: PresentId| m1.contains_key(p_id) == m2.contains_key(p_id) by {
                    lemma_present_views_to_map_lookup(res@, p_id);
                    lemma_presents_to_map_lookup(self.presents@, p_id);
                    if m1.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                                && self.presents@[j].claimed_by == Some(actor)
                                && project_present(self@, p_id, actor) == Some(res@[k]@);
                        assert(self@.presents.contains_key(p_id));
                        assert(self@.presents[p_id] == self.presents@[j]@);
                    }
                    if m2.contains_key(p_id) {
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id;
                        assert(self@.presents[p_id] == self.presents@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id;
                        assert(res@[k].id == p_id);
                    }
                }
            }
            assert forall|p_id: PresentId| m1.contains_key(p_id) implies m1[p_id] == m2[p_id] by {
                lemma_present_views_to_map_lookup(res@, p_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                let j = choose|j: int|
                    0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                        && self.presents@[j].claimed_by == Some(actor)
                        && project_present(self@, p_id, actor) == Some(res@[k]@);
                assert(m1[p_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn export_my_wishes_for_user(&self, actor: UserId) -> (res: Vec<ExecPresentView>)
        requires
            self.exec_wf(),
        ensures
            unique_present_view_ids(res@),
            present_views_to_map(res@) =~= export_user_data(self@, actor).my_wishes,
    {
        let mut res: Vec<ExecPresentView> = Vec::new();
        let mut i: usize = 0;
        while i < self.presents.len()
            invariant
                0 <= i <= self.presents.len(),
                self.exec_wf(),
                unique_present_view_ids(res@),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int|
                        0 <= j < i && self.presents@[j].id == rk.id
                            && is_recipient(self@, self.presents@[j]@, actor)
                            && project_present(self@, self.presents@[j].id, actor) == Some(rk@)
                },
                forall|j: int|
                    0 <= j < i && is_recipient(self@, self.presents@[j]@, actor)
                        && project_present(self@, self.presents@[j].id, actor).is_some()
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id),
            decreases self.presents.len() - i,
        {
            let p = self.presents[i];
            if self.is_recipient_exec(p, actor) {
                if let Some(view) = self.project_present(p.id, actor) {
                    let ghost old_res = res@;
                    res.push(view);
                    proof {
                        lemma_presents_to_map_lookup(self.presents@, p.id);
                        assert(view.id == p.id);
                        assert(unique_present_view_ids(res@)) by {
                            assert forall|a: int, b: int|
                                0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                                implies res@[a].id != res@[b].id
                            by {
                                if a < old_res.len() && b < old_res.len() {
                                    assert(res@[a] == old_res[a]);
                                    assert(res@[b] == old_res[b]);
                                } else if a < old_res.len() {
                                    let ja = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[a].id;
                                    assert(ja != i as int);
                                    assert(self.presents@[ja].id != self.presents@[i as int].id);
                                } else {
                                    let jb = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[b].id;
                                    assert(jb != i as int);
                                    assert(self.presents@[jb].id != self.presents@[i as int].id);
                                }
                            }
                        }
                        assert forall|k: int| 0 <= k < res@.len() implies {
                            let rk = #[trigger] res@[k];
                            exists|j: int|
                                0 <= j < (i + 1) as int && self.presents@[j].id == rk.id
                                    && is_recipient(self@, self.presents@[j]@, actor)
                                    && project_present(self@, self.presents@[j].id, actor) == Some(rk@)
                        } by {
                            if k < old_res.len() {
                                let j = choose|j: int|
                                    0 <= j < i && self.presents@[j].id == old_res[k].id
                                        && is_recipient(self@, self.presents@[j]@, actor)
                                        && project_present(self@, self.presents@[j].id, actor)
                                            == Some(old_res[k]@);
                                assert(0 <= j < (i + 1) as int);
                                assert(res@[k] == old_res[k]);
                            } else {
                                assert(0 <= (i as int) < (i + 1) as int);
                            }
                        }
                        assert forall|j: int|
                            0 <= j < (i + 1) as int
                                && is_recipient(self@, self.presents@[j]@, actor)
                                && project_present(self@, self.presents@[j].id, actor).is_some()
                        implies (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id)
                        by {
                            if j < i as int {
                                let k = choose|k: int|
                                    0 <= k < old_res.len() && old_res[k].id == self.presents@[j].id;
                                assert(0 <= k < res@.len() && res@[k].id == self.presents@[j].id);
                            } else {
                                let k = old_res.len() as int;
                                assert(0 <= k < res@.len()
                                    && res@[k].id == self.presents@[i as int].id);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(export_user_data);
            let m1 = present_views_to_map(res@);
            let m2 = export_user_data(self@, actor).my_wishes;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|p_id: PresentId| m1.contains_key(p_id) == m2.contains_key(p_id) by {
                    lemma_present_views_to_map_lookup(res@, p_id);
                    lemma_presents_to_map_lookup(self.presents@, p_id);
                    if m1.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                                && is_recipient(self@, self.presents@[j]@, actor)
                                && project_present(self@, p_id, actor) == Some(res@[k]@);
                        assert(self@.presents.contains_key(p_id));
                        assert(self@.presents[p_id] == self.presents@[j]@);
                    }
                    if m2.contains_key(p_id) {
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id;
                        assert(self@.presents[p_id] == self.presents@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id;
                        assert(res@[k].id == p_id);
                    }
                }
            }
            assert forall|p_id: PresentId| m1.contains_key(p_id) implies m1[p_id] == m2[p_id] by {
                lemma_present_views_to_map_lookup(res@, p_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                let j = choose|j: int|
                    0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                        && is_recipient(self@, self.presents@[j]@, actor)
                        && project_present(self@, p_id, actor) == Some(res@[k]@);
                assert(m1[p_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    /// Executable GDPR Art. 15 / 20 portable user data export refining `export_user_data` 1-to-1.
    /// Unconditionally redacts claim/purchase status on `actor`'s own wishes (personal & subgroup),
    /// even when `actor` is an admin with `admin_reveal_own_claims` enabled!
    pub fn exec_export_user_data(&self, actor: UserId) -> (res: ExecUserDataExportView)
        requires
            self.exec_wf(),
        ensures
            res@ == export_user_data(self@, actor),
    {
        let consent = match self.find_consent_idx(actor) {
            Some(idx) => Some(self.consents[idx].record),
            None => None,
        };
        let mail_prefs = self.get_mail_preferences(actor);
        let group_memberships = self.export_group_memberships_for_user(actor);
        let private_budgets = self.export_private_budgets_for_user(actor);
        let own_claims = self.export_own_claims_for_user(actor);
        let my_wishes = self.export_my_wishes_for_user(actor);
        let res = ExecUserDataExportView {
            owner: actor,
            consent,
            mail_prefs,
            group_memberships,
            private_budgets,
            own_claims,
            my_wishes,
        };
        proof {
            reveal(export_user_data);
            let spec_v = export_user_data(self@, actor);
            assert(res@.owner == spec_v.owner);
            assert(res@.consent == spec_v.consent);
            assert(res@.mail_prefs == spec_v.mail_prefs);
            assert(res@.group_memberships =~= spec_v.group_memberships);
            assert(res@.private_budgets =~= spec_v.private_budgets);
            assert(res@.own_claims =~= spec_v.own_claims);
            assert(res@.my_wishes =~= spec_v.my_wishes);
            assert(res@ == spec_v);
        }
        res
    }

    fn exec_vec_min_u64(v: &Vec<u64>) -> (res: u64)
        requires
            v.len() > 0,
        ensures
            !v@.to_set().is_empty(),
            is_min_user(v@.to_set(), res),
            res == min_user(v@.to_set()),
    {
        let mut best: u64 = v[0];
        let mut i: usize = 1;
        while i < v.len()
            invariant
                1 <= i <= v.len(),
                exists|k: int| 0 <= k < i && v@[k] == best,
                forall|j: int| 0 <= j < i ==> best <= v@[j],
            decreases v.len() - i,
        {
            if v[i] < best {
                best = v[i];
                assert(v@[i as int] == best);
            }
            i += 1;
        }
        proof {
            let k = choose|k: int| 0 <= k < v@.len() && v@[k] == best;
            assert(v@.to_set().contains(best));
            assert forall|x: UserId| #[trigger] v@.to_set().contains(x) implies best <= x by {
                let j = choose|j: int| 0 <= j < v@.len() && v@[j] == x;
                assert(best <= v@[j]);
            }
            assert(is_min_user(v@.to_set(), best));
            lemma_min_user_spec(v@.to_set());
        }
        best
    }

    fn exec_vec_remove_u64_unique(v: &Vec<u64>, target: u64) -> (res: Vec<u64>)
        ensures
            res@.to_set() =~= v@.to_set().remove(target),
            unique_u64(v@) ==> unique_u64(res@),
            (res.len() == 0) <==> v@.to_set().remove(target).is_empty(),
    {
        let mut res: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        while i < v.len()
            invariant
                0 <= i <= v.len(),
                res@.to_set() =~= v@.subrange(0, i as int).to_set().remove(target),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int| 0 <= j < i && v@[j] == rk
                },
                unique_u64(v@) ==> unique_u64(res@),
            decreases v.len() - i,
        {
            let x = v[i];
            let ghost prev_sub = v@.subrange(0, i as int);
            let ghost next_sub = v@.subrange(0, (i + 1) as int);
            assert(next_sub =~= prev_sub.push(x));
            proof {
                lemma_seq_push_to_set(prev_sub, x);
            }
            if x != target {
                let ghost old_res = res@;
                res.push(x);
                proof {
                    lemma_seq_push_to_set(old_res, x);
                    assert(res@.to_set() =~= next_sub.to_set().remove(target));
                    if unique_u64(v@) {
                        assert(unique_u64(res@)) by {
                            assert forall|a: int, b: int|
                                0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                                implies res@[a] != res@[b]
                            by {
                                if a < old_res.len() && b < old_res.len() {
                                    assert(res@[a] == old_res[a]);
                                    assert(res@[b] == old_res[b]);
                                } else if a < old_res.len() {
                                    let ja = choose|j: int| 0 <= j < i && v@[j] == old_res[a];
                                    assert(ja != i as int);
                                    assert(v@[ja] != v@[i as int]);
                                } else {
                                    let jb = choose|j: int| 0 <= j < i && v@[j] == old_res[b];
                                    assert(jb != i as int);
                                    assert(v@[jb] != v@[i as int]);
                                }
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < res@.len() implies {
                        let rk = #[trigger] res@[k];
                        exists|j: int| 0 <= j < (i + 1) as int && v@[j] == rk
                    } by {
                        if k < old_res.len() {
                            let j = choose|j: int| 0 <= j < i && v@[j] == old_res[k];
                            assert(0 <= j < (i + 1) as int && v@[j] == res@[k]);
                        } else {
                            assert(0 <= (i as int) < (i + 1) as int && v@[i as int] == res@[k]);
                        }
                    }
                }
            } else {
                proof {
                    assert(res@.to_set() =~= next_sub.to_set().remove(target));
                }
            }
            i += 1;
        }
        proof {
            assert(v@.subrange(0, v.len() as int) =~= v@);
            assert(res@.to_set() =~= v@.to_set().remove(target));
            if res.len() == 0 {
                assert(res@.to_set() =~= Set::empty());
            } else {
                assert(res@.to_set().contains(res@[0]));
                assert(!res@.to_set().is_empty());
            }
        }
        res
    }

    fn find_group_idx_in_vec(gs: &Vec<ExecGroup>, group_id: GroupId) -> (res: Option<usize>)
        requires
            unique_group_ids(gs@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < gs@.len()
                    &&& gs@[idx as int].id == group_id
                    &&& groups_to_map(gs@).contains_key(group_id)
                    &&& groups_to_map(gs@)[group_id] == gs@[idx as int]@
                }
                None => !groups_to_map(gs@).contains_key(group_id),
            },
    {
        let mut i: usize = 0;
        while i < gs.len()
            invariant
                0 <= i <= gs.len(),
                unique_group_ids(gs@),
                forall|j: int| 0 <= j < i ==> gs@[j].id != group_id,
            decreases gs.len() - i,
        {
            if gs[i].id == group_id {
                proof {
                    lemma_groups_to_map_lookup(gs@, group_id);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_groups_to_map_lookup(gs@, group_id);
        }
        None
    }

    fn transform_groups_for_erasure(&self, actor: UserId) -> (res: Vec<ExecGroup>)
        requires
            self.exec_wf(),
        ensures
            unique_group_ids(res@),
            unique_group_members(res@),
            groups_to_map(res@) =~= erase_user_account(self@, actor).groups,
    {
        let mut res: Vec<ExecGroup> = Vec::new();
        let ghost mut src: Seq<int> = Seq::empty();
        let mut i: usize = 0;
        while i < self.groups.len()
            invariant
                0 <= i <= self.groups.len(),
                self.exec_wf(),
                unique_group_ids(res@),
                unique_group_members(res@),
                src.len() == res@.len(),
                forall|k: int|
                    0 <= k < res@.len() ==> {
                        let j = #[trigger] src[k];
                        0 <= j < i && self.groups@[j].id == res@[k].id
                            && !self.groups@[j]@.members.remove(actor).is_empty()
                            && res@[k]@ == erase_user_account(self@, actor).groups[self.groups@[j].id]
                    },
                forall|j: int|
                    0 <= j < i && !self.groups@[j]@.members.remove(actor).is_empty()
                        ==> (exists|k: int| 0 <= k < res@.len() && res@[k].id == self.groups@[j].id),
            decreases self.groups.len() - i,
        {
            let g = &self.groups[i];
            let has_actor = Self::vec_contains_u64(&g.members, actor);
            proof {
                lemma_groups_to_map_lookup(self.groups@, g.id);
                assert(self@.groups.contains_key(g.id));
                assert(self@.groups[g.id] == g@);
            }
            if !has_actor {
                let cloned = ExecGroup {
                    id: g.id,
                    created_by: g.created_by,
                    members: g.members.clone(),
                    admins: g.admins.clone(),
                    admin_reveal_own_claims: g.admin_reveal_own_claims.clone(),
                };
                let ghost old_res = res@;
                let ghost old_src = src;
                res.push(cloned);
                proof {
                    src = old_src.push(i as int);
                    reveal(erase_user_account);
                    reveal(surviving_groups_after_erasure);
                    assert(g@.members.contains(g.created_by));
                    assert(g.created_by != actor);
                    assert(g@.members.remove(actor).contains(g.created_by));
                    assert(!g@.members.remove(actor).is_empty());
                    assert(surviving_groups_after_erasure(self@, actor).contains(g.id));
                    assert(cloned@ == erase_user_account(self@, actor).groups[g.id]);
                    assert(unique_group_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = old_src[a];
                                assert(ja != i as int);
                                assert(self.groups@[ja].id != self.groups@[i as int].id);
                            } else {
                                let jb = old_src[b];
                                assert(jb != i as int);
                                assert(self.groups@[jb].id != self.groups@[i as int].id);
                            }
                        }
                    }
                    assert(unique_group_members(res@)) by {
                        assert forall|k: int| 0 <= k < res@.len()
                            implies unique_u64(#[trigger] res@[k].members@)
                        by {
                            if k < old_res.len() {
                                assert(res@[k] == old_res[k]);
                            } else {
                                assert(res@[k].members@ == self.groups@[i as int].members@);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && !self.groups@[j]@.members.remove(actor).is_empty()
                    implies (exists|k: int| 0 <= k < res@.len() && res@[k].id == self.groups@[j].id)
                    by {
                        if j < i as int {
                            let k = choose|k: int| 0 <= k < old_res.len() && old_res[k].id == self.groups@[j].id;
                            assert(0 <= k < res@.len() && res@[k].id == self.groups@[j].id);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k].id == self.groups@[i as int].id);
                        }
                    }
                }
            } else {
                let rem_members = Self::exec_vec_remove_u64_unique(&g.members, actor);
                if rem_members.len() > 0 {
                    let rem_admins = Self::exec_vec_remove_u64_unique(&g.admins, actor);
                    let rem_reveal = Self::vec_remove_u64(&g.admin_reveal_own_claims, actor);
                    let new_creator = if g.created_by != actor {
                        g.created_by
                    } else if rem_admins.len() > 0 {
                        Self::exec_vec_min_u64(&rem_admins)
                    } else {
                        Self::exec_vec_min_u64(&rem_members)
                    };
                    let mut new_admins = rem_admins;
                    let ghost old_new_admins = new_admins@;
                    if !Self::vec_contains_u64(&new_admins, new_creator) {
                        new_admins.push(new_creator);
                        proof {
                            lemma_seq_push_to_set(old_new_admins, new_creator);
                        }
                    } else {
                        proof {
                            assert(old_new_admins.to_set().insert(new_creator)
                                =~= old_new_admins.to_set());
                        }
                    }
                    let new_g = ExecGroup {
                        id: g.id,
                        created_by: new_creator,
                        members: rem_members,
                        admins: new_admins,
                        admin_reveal_own_claims: rem_reveal,
                    };
                    let ghost old_res = res@;
                    let ghost old_src = src;
                    res.push(new_g);
                    proof {
                        src = old_src.push(i as int);
                        reveal(erase_user_account);
                        reveal(surviving_groups_after_erasure);
                        reveal(erased_group_new_creator);
                        assert(!g@.members.remove(actor).is_empty());
                        assert(surviving_groups_after_erasure(self@, actor).contains(g.id));
                        assert(new_creator == erased_group_new_creator(g@, actor));
                        assert(new_g@.members =~= g@.members.remove(actor));
                        assert(new_g@.admins =~= g@.admins.remove(actor).insert(new_creator));
                        assert(new_g@.admin_reveal_own_claims
                            =~= g@.admin_reveal_own_claims.remove(actor));
                        assert(new_g@ == erase_user_account(self@, actor).groups[g.id]);
                        assert(unique_group_ids(res@)) by {
                            assert forall|a: int, b: int|
                                0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                                implies res@[a].id != res@[b].id
                            by {
                                if a < old_res.len() && b < old_res.len() {
                                    assert(res@[a] == old_res[a]);
                                    assert(res@[b] == old_res[b]);
                                } else if a < old_res.len() {
                                    let ja = old_src[a];
                                    assert(ja != i as int);
                                    assert(self.groups@[ja].id != self.groups@[i as int].id);
                                } else {
                                    let jb = old_src[b];
                                    assert(jb != i as int);
                                    assert(self.groups@[jb].id != self.groups@[i as int].id);
                                }
                            }
                        }
                        assert(unique_group_members(res@)) by {
                            assert forall|k: int| 0 <= k < res@.len()
                                implies unique_u64(#[trigger] res@[k].members@)
                            by {
                                if k < old_res.len() {
                                    assert(res@[k] == old_res[k]);
                                }
                            }
                        }
                        assert forall|j: int|
                            0 <= j < (i + 1) as int && !self.groups@[j]@.members.remove(actor).is_empty()
                        implies (exists|k: int| 0 <= k < res@.len() && res@[k].id == self.groups@[j].id)
                        by {
                            if j < i as int {
                                let k = choose|k: int| 0 <= k < old_res.len() && old_res[k].id == self.groups@[j].id;
                                assert(0 <= k < res@.len() && res@[k].id == self.groups@[j].id);
                            } else {
                                let k = old_res.len() as int;
                                assert(0 <= k < res@.len() && res@[k].id == self.groups@[i as int].id);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(erase_user_account);
            reveal(surviving_groups_after_erasure);
            let m1 = groups_to_map(res@);
            let m2 = erase_user_account(self@, actor).groups;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|g_id: GroupId| m1.contains_key(g_id) == m2.contains_key(g_id) by {
                    lemma_groups_to_map_lookup(res@, g_id);
                    lemma_groups_to_map_lookup(self.groups@, g_id);
                    if m1.contains_key(g_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == g_id;
                        let j = src[k];
                        assert(self@.groups.contains_key(g_id));
                        assert(self@.groups[g_id] == self.groups@[j]@);
                    }
                    if m2.contains_key(g_id) {
                        let j = choose|j: int|
                            0 <= j < self.groups@.len() && self.groups@[j].id == g_id;
                        assert(self@.groups[g_id] == self.groups@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.groups@[j].id;
                        assert(res@[k].id == g_id);
                    }
                }
            }
            assert forall|g_id: GroupId| m1.contains_key(g_id) implies m1[g_id] == m2[g_id] by {
                lemma_groups_to_map_lookup(res@, g_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == g_id;
                let j = src[k];
                assert(self.groups@[j].id == g_id);
                assert(m1[g_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn transform_managed_persons_for_erasure(
        &self,
        new_groups: &Vec<ExecGroup>,
        actor: UserId,
    ) -> (res: Vec<ExecManagedPerson>)
        requires
            self.exec_wf(),
            unique_group_ids(new_groups@),
            groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
        ensures
            unique_managed_person_ids(res@),
            managed_persons_to_map(res@) =~= erase_user_account(self@, actor).managed_persons,
    {
        let mut res: Vec<ExecManagedPerson> = Vec::new();
        let ghost mut src: Seq<int> = Seq::empty();
        let mut i: usize = 0;
        while i < self.managed_persons.len()
            invariant
                0 <= i <= self.managed_persons.len(),
                self.exec_wf(),
                unique_group_ids(new_groups@),
                groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
                unique_managed_person_ids(res@),
                src.len() == res@.len(),
                forall|k: int|
                    0 <= k < res@.len() ==> {
                        let j = #[trigger] src[k];
                        0 <= j < i && self.managed_persons@[j].id == res@[k].id
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.managed_persons@[j].group_id)
                            && res@[k]@
                                == erase_user_account(self@, actor)
                                    .managed_persons[self.managed_persons@[j].id]
                    },
                forall|j: int|
                    0 <= j < i
                        && surviving_groups_after_erasure(self@, actor)
                            .contains(self.managed_persons@[j].group_id)
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.managed_persons@[j].id),
            decreases self.managed_persons.len() - i,
        {
            let mp = self.managed_persons[i];
            if let Some(g_idx) = Self::find_group_idx_in_vec(new_groups, mp.group_id) {
                let new_created_by = if mp.created_by == actor {
                    new_groups[g_idx].created_by
                } else {
                    mp.created_by
                };
                let new_mp = ExecManagedPerson {
                    id: mp.id,
                    group_id: mp.group_id,
                    created_by: new_created_by,
                    is_minor: mp.is_minor,
                    has_email: mp.has_email,
                    parental_consent_attested: mp.parental_consent_attested,
                };
                let ghost old_res = res@;
                let ghost old_src = src;
                res.push(new_mp);
                proof {
                    src = old_src.push(i as int);
                    reveal(erase_user_account);
                    reveal(surviving_groups_after_erasure);
                    lemma_managed_persons_to_map_lookup(self.managed_persons@, mp.id);
                    assert(self@.managed_persons.contains_key(mp.id));
                    assert(self@.managed_persons[mp.id] == mp@);
                    assert(surviving_groups_after_erasure(self@, actor).contains(mp.group_id));
                    if mp.created_by == actor {
                        assert(self@.groups[mp.group_id].members.contains(actor));
                        assert(new_groups@[g_idx as int]@.created_by
                            == erased_group_new_creator(self@.groups[mp.group_id], actor));
                    }
                    assert(new_mp@ == erase_user_account(self@, actor).managed_persons[mp.id]);
                    assert(unique_managed_person_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = old_src[a];
                                assert(ja != i as int);
                                assert(self.managed_persons@[ja].id != self.managed_persons@[i as int].id);
                            } else {
                                let jb = old_src[b];
                                assert(jb != i as int);
                                assert(self.managed_persons@[jb].id != self.managed_persons@[i as int].id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.managed_persons@[j].group_id)
                    implies (exists|k: int|
                        0 <= k < res@.len() && res@[k].id == self.managed_persons@[j].id)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len()
                                    && old_res[k].id == self.managed_persons@[j].id;
                            assert(0 <= k < res@.len()
                                && res@[k].id == self.managed_persons@[j].id);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len()
                                && res@[k].id == self.managed_persons@[i as int].id);
                        }
                    }
                }
            } else {
                proof {
                    reveal(erase_user_account);
                }
            }
            i += 1;
        }
        proof {
            reveal(erase_user_account);
            let m1 = managed_persons_to_map(res@);
            let m2 = erase_user_account(self@, actor).managed_persons;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|mp_id: ManagedPersonId| m1.contains_key(mp_id) == m2.contains_key(mp_id) by {
                    lemma_managed_persons_to_map_lookup(res@, mp_id);
                    lemma_managed_persons_to_map_lookup(self.managed_persons@, mp_id);
                    if m1.contains_key(mp_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == mp_id;
                        let j = src[k];
                        assert(self@.managed_persons.contains_key(mp_id));
                        assert(self@.managed_persons[mp_id] == self.managed_persons@[j]@);
                    }
                    if m2.contains_key(mp_id) {
                        let j = choose|j: int|
                            0 <= j < self.managed_persons@.len()
                                && self.managed_persons@[j].id == mp_id;
                        assert(self@.managed_persons[mp_id] == self.managed_persons@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.managed_persons@[j].id;
                        assert(res@[k].id == mp_id);
                    }
                }
            }
            assert forall|mp_id: ManagedPersonId| m1.contains_key(mp_id) implies m1[mp_id] == m2[mp_id] by {
                lemma_managed_persons_to_map_lookup(res@, mp_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == mp_id;
                let j = src[k];
                assert(self.managed_persons@[j].id == mp_id);
                assert(m1[mp_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn transform_subgroups_for_erasure(
        &self,
        new_groups: &Vec<ExecGroup>,
        actor: UserId,
    ) -> (res: Vec<ExecSubgroup>)
        requires
            self.exec_wf(),
            unique_group_ids(new_groups@),
            groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
        ensures
            unique_subgroup_ids(res@),
            subgroups_to_map(res@) =~= erase_user_account(self@, actor).subgroups,
    {
        let mut res: Vec<ExecSubgroup> = Vec::new();
        let ghost mut src: Seq<int> = Seq::empty();
        let mut i: usize = 0;
        while i < self.subgroups.len()
            invariant
                0 <= i <= self.subgroups.len(),
                self.exec_wf(),
                unique_group_ids(new_groups@),
                groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
                unique_subgroup_ids(res@),
                src.len() == res@.len(),
                forall|k: int|
                    0 <= k < res@.len() ==> {
                        let j = #[trigger] src[k];
                        0 <= j < i && self.subgroups@[j].id == res@[k].id
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.subgroups@[j].group_id)
                            && res@[k]@
                                == erase_user_account(self@, actor)
                                    .subgroups[self.subgroups@[j].id]
                    },
                forall|j: int|
                    0 <= j < i
                        && surviving_groups_after_erasure(self@, actor)
                            .contains(self.subgroups@[j].group_id)
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.subgroups@[j].id),
            decreases self.subgroups.len() - i,
        {
            let sg = &self.subgroups[i];
            if Self::find_group_idx_in_vec(new_groups, sg.group_id).is_some() {
                let new_sg = if Self::vec_contains_u64(&sg.account_members, actor) {
                    ExecSubgroup {
                        id: sg.id,
                        group_id: sg.group_id,
                        account_members: Self::vec_remove_u64(&sg.account_members, actor),
                        managed_members: sg.managed_members.clone(),
                    }
                } else {
                    ExecSubgroup {
                        id: sg.id,
                        group_id: sg.group_id,
                        account_members: sg.account_members.clone(),
                        managed_members: sg.managed_members.clone(),
                    }
                };
                let ghost old_res = res@;
                let ghost old_src = src;
                res.push(new_sg);
                proof {
                    src = old_src.push(i as int);
                    reveal(erase_user_account);
                    lemma_subgroups_to_map_lookup(self.subgroups@, sg.id);
                    assert(self@.subgroups.contains_key(sg.id));
                    assert(self@.subgroups[sg.id] == sg@);
                    assert(surviving_groups_after_erasure(self@, actor).contains(sg.group_id));
                    assert(new_sg@ == erase_user_account(self@, actor).subgroups[sg.id]);
                    assert(unique_subgroup_ids(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].id != res@[b].id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = old_src[a];
                                assert(ja != i as int);
                                assert(self.subgroups@[ja].id != self.subgroups@[i as int].id);
                            } else {
                                let jb = old_src[b];
                                assert(jb != i as int);
                                assert(self.subgroups@[jb].id != self.subgroups@[i as int].id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.subgroups@[j].group_id)
                    implies (exists|k: int|
                        0 <= k < res@.len() && res@[k].id == self.subgroups@[j].id)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len()
                                    && old_res[k].id == self.subgroups@[j].id;
                            assert(0 <= k < res@.len() && res@[k].id == self.subgroups@[j].id);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len()
                                && res@[k].id == self.subgroups@[i as int].id);
                        }
                    }
                }
            } else {
                proof {
                    reveal(erase_user_account);
                }
            }
            i += 1;
        }
        proof {
            reveal(erase_user_account);
            let m1 = subgroups_to_map(res@);
            let m2 = erase_user_account(self@, actor).subgroups;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|sg_id: SubgroupId| m1.contains_key(sg_id) == m2.contains_key(sg_id) by {
                    lemma_subgroups_to_map_lookup(res@, sg_id);
                    lemma_subgroups_to_map_lookup(self.subgroups@, sg_id);
                    if m1.contains_key(sg_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == sg_id;
                        let j = src[k];
                        assert(self@.subgroups.contains_key(sg_id));
                        assert(self@.subgroups[sg_id] == self.subgroups@[j]@);
                    }
                    if m2.contains_key(sg_id) {
                        let j = choose|j: int|
                            0 <= j < self.subgroups@.len() && self.subgroups@[j].id == sg_id;
                        assert(self@.subgroups[sg_id] == self.subgroups@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.subgroups@[j].id;
                        assert(res@[k].id == sg_id);
                    }
                }
            }
            assert forall|sg_id: SubgroupId| m1.contains_key(sg_id) implies m1[sg_id] == m2[sg_id] by {
                lemma_subgroups_to_map_lookup(res@, sg_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == sg_id;
                let j = src[k];
                assert(self.subgroups@[j].id == sg_id);
                assert(m1[sg_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn transform_presents_for_erasure(
        &self,
        new_groups: &Vec<ExecGroup>,
        actor: UserId,
    ) -> (res: Vec<ExecPresent>)
        requires
            self.exec_wf(),
            unique_group_ids(new_groups@),
            groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
        ensures
            unique_present_ids(res@),
            presents_to_map(res@) =~= erase_user_account(self@, actor).presents,
    {
        let mut res: Vec<ExecPresent> = Vec::new();
        let mut i: usize = 0;
        while i < self.presents.len()
            invariant
                0 <= i <= self.presents.len(),
                self.exec_wf(),
                unique_group_ids(new_groups@),
                groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
                unique_present_ids(res@),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int|
                        0 <= j < i && self.presents@[j].id == rk.id
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.presents@[j].group_id)
                            && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                            && rk@
                                == erase_user_account(self@, actor)
                                    .presents[self.presents@[j].id]
                },
                forall|j: int|
                    0 <= j < i
                        && surviving_groups_after_erasure(self@, actor)
                            .contains(self.presents@[j].group_id)
                        && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                        ==> (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id),
            decreases self.presents.len() - i,
        {
            let p = self.presents[i];
            let is_actors_personal_wish = match p.target {
                RecipientTarget::AccountUser(u) => u == actor,
                _ => false,
            };
            if !is_actors_personal_wish {
                if let Some(g_idx) = Self::find_group_idx_in_vec(new_groups, p.group_id) {
                    let new_created_by = if p.created_by == actor {
                        new_groups[g_idx].created_by
                    } else {
                        p.created_by
                    };
                    let claimed_by_actor = match p.claimed_by {
                        Some(u) => u == actor,
                        None => false,
                    };
                    let new_claimed_by = if claimed_by_actor { None } else { p.claimed_by };
                    let new_purchased = if claimed_by_actor { false } else { p.purchased };
                    let new_p = ExecPresent {
                        id: p.id,
                        group_id: p.group_id,
                        target: p.target,
                        created_by: new_created_by,
                        content_id: p.content_id,
                        price_cents: p.price_cents,
                        claimed_by: new_claimed_by,
                        purchased: new_purchased,
                    };
                    let ghost old_res = res@;
                    res.push(new_p);
                    proof {
                        reveal(erase_user_account);
                        lemma_presents_to_map_lookup(self.presents@, p.id);
                        assert(self@.presents.contains_key(p.id));
                        assert(self@.presents[p.id] == p@);
                        assert(surviving_groups_after_erasure(self@, actor).contains(p.group_id));
                        assert(p.target != RecipientTarget::AccountUser(actor));
                        if p.created_by == actor {
                            assert(self@.groups[p.group_id].members.contains(actor));
                            assert(new_groups@[g_idx as int]@.created_by
                                == erased_group_new_creator(self@.groups[p.group_id], actor));
                        }
                        assert(new_p@ == erase_user_account(self@, actor).presents[p.id]);
                        assert(unique_present_ids(res@)) by {
                            assert forall|a: int, b: int|
                                0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                                implies res@[a].id != res@[b].id
                            by {
                                if a < old_res.len() && b < old_res.len() {
                                    assert(res@[a] == old_res[a]);
                                    assert(res@[b] == old_res[b]);
                                } else if a < old_res.len() {
                                    let ja = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[a].id;
                                    assert(ja != i as int);
                                    assert(self.presents@[ja].id != self.presents@[i as int].id);
                                } else {
                                    let jb = choose|j: int|
                                        0 <= j < i && self.presents@[j].id == old_res[b].id;
                                    assert(jb != i as int);
                                    assert(self.presents@[jb].id != self.presents@[i as int].id);
                                }
                            }
                        }
                        assert forall|k: int| 0 <= k < res@.len() implies {
                            let rk = #[trigger] res@[k];
                            exists|j: int|
                                0 <= j < (i + 1) as int && self.presents@[j].id == rk.id
                                    && surviving_groups_after_erasure(self@, actor)
                                        .contains(self.presents@[j].group_id)
                                    && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                                    && rk@
                                        == erase_user_account(self@, actor)
                                            .presents[self.presents@[j].id]
                        } by {
                            if k < old_res.len() {
                                let j = choose|j: int|
                                    0 <= j < i && self.presents@[j].id == old_res[k].id
                                        && surviving_groups_after_erasure(self@, actor)
                                            .contains(self.presents@[j].group_id)
                                        && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                                        && old_res[k]@
                                            == erase_user_account(self@, actor)
                                                .presents[self.presents@[j].id];
                                assert(0 <= j < (i + 1) as int);
                                assert(res@[k] == old_res[k]);
                            } else {
                                assert(0 <= (i as int) < (i + 1) as int);
                            }
                        }
                        assert forall|j: int|
                            0 <= j < (i + 1) as int
                                && surviving_groups_after_erasure(self@, actor)
                                    .contains(self.presents@[j].group_id)
                                && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                        implies (exists|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id)
                        by {
                            if j < i as int {
                                let k = choose|k: int|
                                    0 <= k < old_res.len() && old_res[k].id == self.presents@[j].id;
                                assert(0 <= k < res@.len() && res@[k].id == self.presents@[j].id);
                            } else {
                                let k = old_res.len() as int;
                                assert(0 <= k < res@.len()
                                    && res@[k].id == self.presents@[i as int].id);
                            }
                        }
                    }
                } else {
                    proof {
                        reveal(erase_user_account);
                    }
                }
            }
            i += 1;
        }
        proof {
            reveal(erase_user_account);
            let m1 = presents_to_map(res@);
            let m2 = erase_user_account(self@, actor).presents;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|p_id: PresentId| m1.contains_key(p_id) == m2.contains_key(p_id) by {
                    lemma_presents_to_map_lookup(res@, p_id);
                    lemma_presents_to_map_lookup(self.presents@, p_id);
                    if m1.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                                && surviving_groups_after_erasure(self@, actor)
                                    .contains(self.presents@[j].group_id)
                                && self.presents@[j].target != RecipientTarget::AccountUser(actor);
                        assert(self@.presents.contains_key(p_id));
                        assert(self@.presents[p_id] == self.presents@[j]@);
                    }
                    if m2.contains_key(p_id) {
                        let j = choose|j: int|
                            0 <= j < self.presents@.len() && self.presents@[j].id == p_id;
                        assert(self@.presents[p_id] == self.presents@[j]@);
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].id == self.presents@[j].id;
                        assert(res@[k].id == p_id);
                    }
                }
            }
            assert forall|p_id: PresentId| m1.contains_key(p_id) implies m1[p_id] == m2[p_id] by {
                lemma_presents_to_map_lookup(res@, p_id);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].id == p_id;
                let j = choose|j: int|
                    0 <= j < self.presents@.len() && self.presents@[j].id == p_id
                        && surviving_groups_after_erasure(self@, actor)
                            .contains(self.presents@[j].group_id)
                        && self.presents@[j].target != RecipientTarget::AccountUser(actor)
                        && res@[k]@
                            == erase_user_account(self@, actor)
                                .presents[self.presents@[j].id];
                assert(m1[p_id] == res@[k]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn transform_budgets_for_erasure(
        &self,
        new_groups: &Vec<ExecGroup>,
        actor: UserId,
    ) -> (res: Vec<ExecBudgetRecord>)
        requires
            self.exec_wf(),
            unique_group_ids(new_groups@),
            groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
        ensures
            unique_budget_keys(res@),
            budgets_to_map(res@) =~= erase_user_account(self@, actor).budgets,
    {
        let mut res: Vec<ExecBudgetRecord> = Vec::new();
        let mut i: usize = 0;
        while i < self.budgets.len()
            invariant
                0 <= i <= self.budgets.len(),
                self.exec_wf(),
                unique_group_ids(new_groups@),
                groups_to_map(new_groups@) =~= erase_user_account(self@, actor).groups,
                unique_budget_keys(res@),
                forall|k: int| 0 <= k < res@.len() ==> {
                    let rk = #[trigger] res@[k];
                    exists|j: int|
                        0 <= j < i && rk.group_id == self.budgets@[j].group_id
                            && rk.owner == self.budgets@[j].owner
                            && rk.subgroup_budgets@ == self.budgets@[j].subgroup_budgets@
                            && rk@ == self.budgets@[j]@
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.budgets@[j].group_id)
                            && self.budgets@[j].owner != actor
                },
                forall|j: int|
                    0 <= j < i
                        && surviving_groups_after_erasure(self@, actor)
                            .contains(self.budgets@[j].group_id)
                        && self.budgets@[j].owner != actor
                        ==> (exists|k: int|
                            0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k].owner == self.budgets@[j].owner
                                && res@[k]@ == self.budgets@[j]@),
            decreases self.budgets.len() - i,
        {
            let b = &self.budgets[i];
            if b.owner != actor && Self::find_group_idx_in_vec(new_groups, b.group_id).is_some() {
                let cloned = ExecBudgetRecord {
                    group_id: b.group_id,
                    owner: b.owner,
                    total_budget: b.total_budget,
                    subgroup_budgets: b.subgroup_budgets.clone(),
                };
                let ghost old_res = res@;
                res.push(cloned);
                proof {
                    reveal(erase_user_account);
                    assert(res@[old_res.len() as int].group_id == self.budgets@[i as int].group_id);
                    assert(res@[old_res.len() as int].owner == self.budgets@[i as int].owner);
                    assert(res@[old_res.len() as int].subgroup_budgets@
                        == self.budgets@[i as int].subgroup_budgets@);
                    assert(res@[old_res.len() as int]@ == self.budgets@[i as int]@);
                    assert(unique_budget_keys(res@)) by {
                        assert forall|a: int, c: int|
                            0 <= a < res@.len() && 0 <= c < res@.len() && a != c
                            implies (res@[a].group_id, res@[a].owner)
                                != (res@[c].group_id, res@[c].owner)
                        by {
                            if a < old_res.len() && c < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[c] == old_res[c]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int|
                                    0 <= j < i && old_res[a].group_id == self.budgets@[j].group_id
                                        && old_res[a].owner == self.budgets@[j].owner;
                                assert(ja != i as int);
                                assert((self.budgets@[ja].group_id, self.budgets@[ja].owner)
                                    != (self.budgets@[i as int].group_id, self.budgets@[i as int].owner));
                            } else {
                                let jc = choose|j: int|
                                    0 <= j < i && old_res[c].group_id == self.budgets@[j].group_id
                                        && old_res[c].owner == self.budgets@[j].owner;
                                assert(jc != i as int);
                                assert((self.budgets@[jc].group_id, self.budgets@[jc].owner)
                                    != (self.budgets@[i as int].group_id, self.budgets@[i as int].owner));
                            }
                        }
                        assert forall|k: int| 0 <= k < res@.len()
                            implies unique_sg_budget_ids(#[trigger] res@[k].subgroup_budgets@)
                        by {
                            if k < old_res.len() {
                                assert(res@[k] == old_res[k]);
                            } else {
                                assert(res@[k].subgroup_budgets@
                                    == self.budgets@[i as int].subgroup_budgets@);
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < res@.len() implies {
                        let rk = #[trigger] res@[k];
                        exists|j: int|
                            0 <= j < (i + 1) as int && rk.group_id == self.budgets@[j].group_id
                                && rk.owner == self.budgets@[j].owner
                                && rk.subgroup_budgets@ == self.budgets@[j].subgroup_budgets@
                                && rk@ == self.budgets@[j]@
                                && surviving_groups_after_erasure(self@, actor)
                                    .contains(self.budgets@[j].group_id)
                                && self.budgets@[j].owner != actor
                    } by {
                        if k < old_res.len() {
                            let j = choose|j: int|
                                0 <= j < i && old_res[k].group_id == self.budgets@[j].group_id
                                    && old_res[k].owner == self.budgets@[j].owner
                                    && old_res[k].subgroup_budgets@ == self.budgets@[j].subgroup_budgets@
                                    && old_res[k]@ == self.budgets@[j]@
                                    && surviving_groups_after_erasure(self@, actor)
                                        .contains(self.budgets@[j].group_id)
                                    && self.budgets@[j].owner != actor;
                            assert(0 <= j < (i + 1) as int);
                            assert(res@[k] == old_res[k]);
                        } else {
                            assert(0 <= (i as int) < (i + 1) as int);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int
                            && surviving_groups_after_erasure(self@, actor)
                                .contains(self.budgets@[j].group_id)
                            && self.budgets@[j].owner != actor
                    implies (exists|k: int|
                        0 <= k < res@.len()
                            && res@[k].group_id == self.budgets@[j].group_id
                            && res@[k].owner == self.budgets@[j].owner
                            && res@[k]@ == self.budgets@[j]@)
                    by {
                        if j < i as int {
                            let k = choose|k: int|
                                0 <= k < old_res.len()
                                    && old_res[k].group_id == self.budgets@[j].group_id
                                    && old_res[k].owner == self.budgets@[j].owner
                                    && old_res[k]@ == self.budgets@[j]@;
                            assert(0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k].owner == self.budgets@[j].owner
                                && res@[k]@ == self.budgets@[j]@);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[i as int].group_id
                                && res@[k].owner == self.budgets@[i as int].owner
                                && res@[k]@ == self.budgets@[i as int]@);
                        }
                    }
                }
            } else {
                proof {
                    reveal(erase_user_account);
                }
            }
            i += 1;
        }
        proof {
            reveal(erase_user_account);
            let m1 = budgets_to_map(res@);
            let m2 = erase_user_account(self@, actor).budgets;
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|key: (GroupId, UserId)| m1.contains_key(key) == m2.contains_key(key) by {
                    lemma_budgets_to_map_lookup(res@, key);
                    lemma_budgets_to_map_lookup(self.budgets@, key);
                    if m1.contains_key(key) {
                        let k = choose|k: int|
                            0 <= k < res@.len() && res@[k].group_id == key.0 && res@[k].owner == key.1;
                        let j = choose|j: int|
                            0 <= j < self.budgets@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k].owner == self.budgets@[j].owner
                                && res@[k]@ == self.budgets@[j]@
                                && surviving_groups_after_erasure(self@, actor)
                                    .contains(self.budgets@[j].group_id)
                                && self.budgets@[j].owner != actor;
                        assert(self@.budgets.contains_key(key));
                    }
                    if m2.contains_key(key) {
                        let j = choose|j: int|
                            0 <= j < self.budgets@.len() && self.budgets@[j].group_id == key.0
                                && self.budgets@[j].owner == key.1;
                        let k = choose|k: int|
                            0 <= k < res@.len()
                                && res@[k].group_id == self.budgets@[j].group_id
                                && res@[k].owner == self.budgets@[j].owner
                                && res@[k]@ == self.budgets@[j]@;
                        assert(res@[k].group_id == key.0 && res@[k].owner == key.1);
                    }
                }
            }
            assert forall|key: (GroupId, UserId)| m1.contains_key(key) implies m1[key] == m2[key] by {
                lemma_budgets_to_map_lookup(res@, key);
                lemma_budgets_to_map_lookup(self.budgets@, key);
                let k = choose|k: int|
                    0 <= k < res@.len() && res@[k].group_id == key.0 && res@[k].owner == key.1;
                let j = choose|j: int|
                    0 <= j < self.budgets@.len()
                        && res@[k].group_id == self.budgets@[j].group_id
                        && res@[k].owner == self.budgets@[j].owner
                        && res@[k]@ == self.budgets@[j]@;
                assert(self@.budgets[key] == self.budgets@[j]@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn filter_mail_prefs_without_user(
        ms: &Vec<ExecMailPrefEntry>,
        actor: UserId,
    ) -> (res: Vec<ExecMailPrefEntry>)
        requires
            unique_mail_pref_users(ms@),
        ensures
            unique_mail_pref_users(res@),
            mail_prefs_to_map(res@) =~= mail_prefs_to_map(ms@).remove(actor),
    {
        let mut res: Vec<ExecMailPrefEntry> = Vec::new();
        let mut i: usize = 0;
        while i < ms.len()
            invariant
                0 <= i <= ms.len(),
                unique_mail_pref_users(ms@),
                unique_mail_pref_users(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int| 0 <= j < i && ms@[j] == res@[k])
                            && res@[k].user_id != actor
                    ),
                forall|j: int|
                    0 <= j < i && ms@[j].user_id != actor
                        ==> (exists|k: int| 0 <= k < res@.len() && res@[k] == ms@[j]),
            decreases ms.len() - i,
        {
            let m = ms[i];
            if m.user_id != actor {
                let ghost old_res = res@;
                res.push(m);
                proof {
                    assert(unique_mail_pref_users(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].user_id != res@[b].user_id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int| 0 <= j < i && ms@[j] == old_res[a];
                                assert(ja != i as int);
                                assert(ms@[ja].user_id != ms@[i as int].user_id);
                            } else {
                                let jb = choose|j: int| 0 <= j < i && ms@[j] == old_res[b];
                                assert(jb != i as int);
                                assert(ms@[jb].user_id != ms@[i as int].user_id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && ms@[j].user_id != actor
                    implies (exists|k: int| 0 <= k < res@.len() && res@[k] == ms@[j])
                    by {
                        if j < i as int {
                            let k = choose|k: int| 0 <= k < old_res.len() && old_res[k] == ms@[j];
                            assert(0 <= k < res@.len() && res@[k] == ms@[j]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k] == ms@[i as int]);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = mail_prefs_to_map(res@);
            let m2 = mail_prefs_to_map(ms@).remove(actor);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|u: UserId| m1.contains_key(u) == m2.contains_key(u) by {
                    lemma_mail_prefs_to_map_lookup(res@, u);
                    lemma_mail_prefs_to_map_lookup(ms@, u);
                    if m1.contains_key(u) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].user_id == u;
                        let j = choose|j: int| 0 <= j < ms@.len() && ms@[j] == res@[k];
                        assert(u != actor);
                    }
                    if m2.contains_key(u) {
                        let j = choose|j: int| 0 <= j < ms@.len() && ms@[j].user_id == u;
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k] == ms@[j];
                        assert(res@[k].user_id == u);
                    }
                }
            }
            assert forall|u: UserId| m1.contains_key(u) implies m1[u] == m2[u] by {
                lemma_mail_prefs_to_map_lookup(res@, u);
                lemma_mail_prefs_to_map_lookup(ms@, u);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].user_id == u;
                let j = choose|j: int| 0 <= j < ms@.len() && ms@[j] == res@[k];
                assert(m1[u] == res@[k].prefs);
            }
            assert(m1 =~= m2);
        }
        res
    }

    fn filter_consents_without_user(
        cs: &Vec<ExecConsentEntry>,
        actor: UserId,
    ) -> (res: Vec<ExecConsentEntry>)
        requires
            unique_consent_users(cs@),
        ensures
            unique_consent_users(res@),
            consents_to_map(res@) =~= consents_to_map(cs@).remove(actor),
    {
        let mut res: Vec<ExecConsentEntry> = Vec::new();
        proof {
            reveal(unique_consent_users);
        }
        let mut i: usize = 0;
        while i < cs.len()
            invariant
                0 <= i <= cs.len(),
                unique_consent_users(cs@),
                unique_consent_users(res@),
                forall|k: int|
                    0 <= k < res@.len() ==> (
                        (exists|j: int| 0 <= j < i && cs@[j] == res@[k])
                            && res@[k].user_id != actor
                    ),
                forall|j: int|
                    0 <= j < i && cs@[j].user_id != actor
                        ==> (exists|k: int| 0 <= k < res@.len() && res@[k] == cs@[j]),
            decreases cs.len() - i,
        {
            let c = cs[i];
            if c.user_id != actor {
                let ghost old_res = res@;
                res.push(c);
                proof {
                    reveal(unique_consent_users);
                    assert(unique_consent_users(res@)) by {
                        assert forall|a: int, b: int|
                            0 <= a < res@.len() && 0 <= b < res@.len() && a != b
                            implies res@[a].user_id != res@[b].user_id
                        by {
                            if a < old_res.len() && b < old_res.len() {
                                assert(res@[a] == old_res[a]);
                                assert(res@[b] == old_res[b]);
                            } else if a < old_res.len() {
                                let ja = choose|j: int| 0 <= j < i && cs@[j] == old_res[a];
                                assert(ja != i as int);
                                assert(cs@[ja].user_id != cs@[i as int].user_id);
                            } else {
                                let jb = choose|j: int| 0 <= j < i && cs@[j] == old_res[b];
                                assert(jb != i as int);
                                assert(cs@[jb].user_id != cs@[i as int].user_id);
                            }
                        }
                    }
                    assert forall|j: int|
                        0 <= j < (i + 1) as int && cs@[j].user_id != actor
                    implies (exists|k: int| 0 <= k < res@.len() && res@[k] == cs@[j])
                    by {
                        if j < i as int {
                            let k = choose|k: int| 0 <= k < old_res.len() && old_res[k] == cs@[j];
                            assert(0 <= k < res@.len() && res@[k] == cs@[j]);
                        } else {
                            let k = old_res.len() as int;
                            assert(0 <= k < res@.len() && res@[k] == cs@[i as int]);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            let m1 = consents_to_map(res@);
            let m2 = consents_to_map(cs@).remove(actor);
            assert(m1.dom() =~= m2.dom()) by {
                assert forall|u: UserId| m1.contains_key(u) == m2.contains_key(u) by {
                    lemma_consents_to_map_lookup(res@, u);
                    lemma_consents_to_map_lookup(cs@, u);
                    if m1.contains_key(u) {
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k].user_id == u;
                        let j = choose|j: int| 0 <= j < cs@.len() && cs@[j] == res@[k];
                        assert(u != actor);
                    }
                    if m2.contains_key(u) {
                        let j = choose|j: int| 0 <= j < cs@.len() && cs@[j].user_id == u;
                        let k = choose|k: int| 0 <= k < res@.len() && res@[k] == cs@[j];
                        assert(res@[k].user_id == u);
                    }
                }
            }
            assert forall|u: UserId| m1.contains_key(u) implies m1[u] == m2[u] by {
                lemma_consents_to_map_lookup(res@, u);
                lemma_consents_to_map_lookup(cs@, u);
                let k = choose|k: int| 0 <= k < res@.len() && res@[k].user_id == u;
                let j = choose|j: int| 0 <= j < cs@.len() && cs@[j] == res@[k];
                assert(m1[u] == res@[k].record@);
            }
            assert(m1 =~= m2);
        }
        res
    }

    /// Executable GDPR Art. 17 complete account erasure refining `erase_user_account` 1-to-1.
    pub fn exec_erase_user_account(&mut self, actor: UserId)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            final(self)@ == erase_user_account(old(self)@, actor),
    {
        let new_groups = self.transform_groups_for_erasure(actor);
        let new_mps = self.transform_managed_persons_for_erasure(&new_groups, actor);
        let new_sgs = self.transform_subgroups_for_erasure(&new_groups, actor);
        let new_ps = self.transform_presents_for_erasure(&new_groups, actor);
        let new_bs = self.transform_budgets_for_erasure(&new_groups, actor);
        let new_mail_prefs = Self::filter_mail_prefs_without_user(&self.mail_prefs, actor);
        let new_consents = Self::filter_consents_without_user(&self.consents, actor);
        self.groups = new_groups;
        self.managed_persons = new_mps;
        self.subgroups = new_sgs;
        self.presents = new_ps;
        self.budgets = new_bs;
        self.mail_prefs = new_mail_prefs;
        self.consents = new_consents;
        proof {
            reveal(erase_user_account);
            let spec_next = erase_user_account(old(self)@, actor);
            assert(self@.groups =~= spec_next.groups);
            assert(self@.managed_persons =~= spec_next.managed_persons);
            assert(self@.subgroups =~= spec_next.subgroups);
            assert(self@.presents =~= spec_next.presents);
            assert(self@.budgets =~= spec_next.budgets);
            assert(self@.mail_prefs =~= spec_next.mail_prefs);
            assert(self@.consents =~= spec_next.consents);
            assert(self@ == spec_next);
            lemma_gdpr_art17_erasure_preserves_wf_and_leaves_zero_residuals(old(self)@, actor);
        }
    }
}

// ============================================================================
// 10. End-to-End Verified Scenario (All 3 Target Kinds + Subgroups + Budgets)
// ============================================================================

fn scenario_individual_privacy() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let outsider: UserId = 4;
    let family_group: GroupId = 100;
    let espresso_machine: PresentId = 1001;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r3 = state.join_group(family_group, carol);
    assert(r3.is_ok());

    let r4 = state.add_present(
        alice,
        espresso_machine,
        family_group,
        RecipientTarget::AccountUser(alice),
        42,
        Some(15_000),
    );
    assert(r4.is_ok());

    // Alice cannot self-claim; outsider has no access.
    let r_self = state.claim_present(alice, espresso_machine);
    assert(r_self == Err(ProtocolError::SelfActionForbidden));
    let outsider_view = state.project_present(espresso_machine, outsider);
    assert(outsider_view.is_none());
    let r_out = state.claim_present(outsider, espresso_machine);
    assert(r_out == Err(ProtocolError::NotGroupMember));

    // Bob claims & purchases; Carol is blocked from double-buying and sees Bob's claim.
    let r5 = state.claim_present(bob, espresso_machine);
    assert(r5.is_ok());
    let r_double = state.claim_present(carol, espresso_machine);
    assert(r_double == Err(ProtocolError::AlreadyClaimed));
    let r6 = state.mark_purchased(bob, espresso_machine, true);
    assert(r6.is_ok());
    let r_carol_unclaim = state.unclaim_present(carol, espresso_machine);
    assert(r_carol_unclaim == Err(ProtocolError::NotClaimedByActor));

    let carol_view = state.project_present(espresso_machine, carol);
    assert(carol_view.is_some());
    assert(carol_view.unwrap().claimed_by == Some(bob));
    assert(carol_view.unwrap().purchased);

    // Alice stays 100% blind & gets identical SelfActionForbidden (zero oracle leak).
    let alice_view = state.project_present(espresso_machine, alice);
    assert(alice_view.is_some());
    assert(alice_view.unwrap().claimed_by.is_none());
    assert(!alice_view.unwrap().purchased);
    let r_self_after = state.claim_present(alice, espresso_machine);
    assert(r_self_after == Err(ProtocolError::SelfActionForbidden));
}

fn scenario_managed_person_visibility() {
    let alice: UserId = 1;
    let carol: UserId = 3;
    let family_group: GroupId = 100;
    let child_timmy: ManagedPersonId = 200;
    let lego_castle: PresentId = 1002;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, carol);
    assert(r2.is_ok());
    let r_mp = state.create_managed_person(alice, family_group, child_timmy, true, false, true);
    assert(r_mp.is_ok());
    let r_child_p = state.add_present(
        alice,
        lego_castle,
        family_group,
        RecipientTarget::ManagedPerson(child_timmy),
        77,
        Some(5_000),
    );
    assert(r_child_p.is_ok());

    // Carol claims Timmy's gift; Alice (the parent who created it!) sees Carol's claim.
    let r_carol_child = state.claim_present(carol, lego_castle);
    assert(r_carol_child.is_ok());
    let alice_child_view = state.project_present(lego_castle, alice);
    assert(alice_child_view.is_some());
    assert(alice_child_view.unwrap().claimed_by == Some(carol));
    // Any group member (not only `created_by`) can edit a ManagedPerson's wishlist item.
    let r_carol_edit_child = state.edit_present(carol, lego_castle, 78, Some(5_500));
    assert(r_carol_edit_child.is_ok());
}

#[verifier::rlimit(25)]
fn scenario_subgroup_privacy_and_conflict() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let family_group: GroupId = 100;
    let child_timmy: ManagedPersonId = 200;
    let smith_family_sg: SubgroupId = 300;
    let board_game_bundle: PresentId = 1003;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r3 = state.join_group(family_group, carol);
    assert(r3.is_ok());
    let r_mp = state.create_managed_person(alice, family_group, child_timmy, true, false, true);
    assert(r_mp.is_ok());
    let r_sg = state.create_subgroup(alice, family_group, smith_family_sg);
    assert(r_sg.is_ok());
    let r_asgn_a = state.assign_member_to_subgroup(alice, family_group, smith_family_sg, alice);
    assert(r_asgn_a.is_ok());
    let r_asgn_t = state.assign_managed_person_to_subgroup(
        alice,
        family_group,
        smith_family_sg,
        child_timmy,
    );
    assert(r_asgn_t.is_ok());
    let r_sg_p = state.add_present(
        alice,
        board_game_bundle,
        family_group,
        RecipientTarget::Subgroup(smith_family_sg),
        99,
        Some(8_000),
    );
    assert(r_sg_p.is_ok());

    // Bob (non-member of Smith Family) claims the subgroup gift.
    let r_bob_sg = state.claim_present(bob, board_game_bundle);
    assert(r_bob_sg.is_ok());
    // Alice (member of Smith Family) stays blind & gets SelfActionForbidden.
    let alice_sg_view = state.project_present(board_game_bundle, alice);
    assert(alice_sg_view.is_some());
    assert(alice_sg_view.unwrap().claimed_by.is_none());
    assert(!alice_sg_view.unwrap().purchased);
    let r_alice_sg_self = state.claim_present(alice, board_game_bundle);
    assert(r_alice_sg_self == Err(ProtocolError::SelfActionForbidden));
    // Carol (non-member of Smith Family) sees Bob's claim.
    let carol_sg_view = state.project_present(board_game_bundle, carol);
    assert(carol_sg_view.is_some());
    assert(carol_sg_view.unwrap().claimed_by == Some(bob));
    // Oracle-resistance: Alice (member of Smith Family) trying to assign Bob gets
    // SelfActionForbidden BEFORE checking active claims (zero buyer-discovery oracle!).
    let r_oracle = state.assign_member_to_subgroup(alice, family_group, smith_family_sg, bob);
    assert(r_oracle == Err(ProtocolError::SelfActionForbidden));
    // Active-claim safety: Bob (self-assigning) or Carol (non-member of Smith Family)
    // trying to assign Bob into Smith Family MUST fail with ActiveClaimConflict!
    let r_conflict = state.assign_member_to_subgroup(bob, family_group, smith_family_sg, bob);
    assert(r_conflict == Err(ProtocolError::ActiveClaimConflict));
}

fn scenario_private_budgets() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let family_group: GroupId = 100;
    let smith_family_sg: SubgroupId = 300;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r_sg = state.create_subgroup(alice, family_group, smith_family_sg);
    assert(r_sg.is_ok());

    let r_b1 = state.set_total_budget(bob, family_group, bob, Some(25_000));
    assert(r_b1.is_ok());
    let r_b2 = state.set_subgroup_budget(bob, family_group, bob, smith_family_sg, 25_000);
    assert(r_b2.is_ok());
    // Alice cannot view or mutate Bob's private budget!
    let alice_sees_bob_budget = state.view_budget(family_group, bob, alice);
    assert(alice_sees_bob_budget.is_none());
    let alice_mutates_bob_budget = state.set_total_budget(alice, family_group, bob, Some(1));
    assert(alice_mutates_bob_budget == Err(ProtocolError::NotBudgetOwner));
    // Bob views his own budget and checks exact integer status thresholds (incl. zero budget).
    let bob_sees_own_budget = state.view_budget(family_group, bob, bob);
    assert(bob_sees_own_budget.is_some());
    let st_zero_ok = exec_budget_status(0, 0);
    assert(st_zero_ok == BudgetStatus::Under);
    let st_zero_over = exec_budget_status(0, 1);
    assert(st_zero_over == BudgetStatus::Over);
    let st_under = exec_budget_status(10_000, 8_499);
    assert(st_under == BudgetStatus::Under);
    let st_near_lo = exec_budget_status(10_000, 8_500);
    assert(st_near_lo == BudgetStatus::Near);
    let st_near_hi = exec_budget_status(10_000, 10_000);
    assert(st_near_hi == BudgetStatus::Near);
    let st_over = exec_budget_status(10_000, 10_001);
    assert(st_over == BudgetStatus::Over);
}

fn scenario_delete_group_authorization() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let outsider: UserId = 4;
    let group1: GroupId = 101;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(group1, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(group1, bob);
    assert(r2.is_ok());

    // Outsider (NotGroupMember) & non-creator member Bob (Forbidden) are rejected!
    let r_out_prev = state.preview_delete_group(outsider, group1);
    assert(r_out_prev == Err(ProtocolError::NotGroupMember));
    let r_out_del = state.delete_group(outsider, group1);
    assert(r_out_del == Err(ProtocolError::NotGroupMember));

    let r_bob_prev = state.preview_delete_group(bob, group1);
    assert(r_bob_prev == Err(ProtocolError::Forbidden));
    let r_bob_del = state.delete_group(bob, group1);
    assert(r_bob_del == Err(ProtocolError::Forbidden));

    // Creator Alice succeeds on preview and delete.
    let r_alice_prev = state.preview_delete_group(alice, group1);
    assert(r_alice_prev.is_ok());
    let r_alice_del = state.delete_group(alice, group1);
    assert(r_alice_del.is_ok());
    let r_missing = state.preview_delete_group(alice, group1);
    assert(r_missing == Err(ProtocolError::GroupNotFound));
}

proof fn lemma_claim_present_differs_only_in_claim_status(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
)
    requires
        wf(s),
        claim_present(s, actor, p_id).is_ok(),
    ensures
        states_differ_only_in_claim_status(s, claim_present(s, actor, p_id).unwrap(), p_id),
{
    let s2 = claim_present(s, actor, p_id).unwrap();
    assert(s.presents.contains_key(p_id));
    assert(s.presents.dom() =~= s2.presents.dom());
}

fn scenario_delete_group_preview_non_interference() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let group1: GroupId = 101;
    let g1_sg: SubgroupId = 301;
    let g1_alice_wish: PresentId = 1101;
    let g1_sg_wish: PresentId = 1102;

    let mut state = ExecSystemState::new();
    let r = state.create_group(group1, alice);
    assert(r.is_ok());
    let r = state.join_group(group1, bob);
    assert(r.is_ok());
    let r = state.join_group(group1, carol);
    assert(r.is_ok());
    let r = state.create_subgroup(alice, group1, g1_sg);
    assert(r.is_ok());
    let r = state.assign_member_to_subgroup(alice, group1, g1_sg, alice);
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        g1_alice_wish,
        group1,
        RecipientTarget::AccountUser(alice),
        10,
        Some(5_000),
    );
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        g1_sg_wish,
        group1,
        RecipientTarget::Subgroup(g1_sg),
        11,
        Some(8_000),
    );
    assert(r.is_ok());

    // Preview BEFORE vs AFTER Bob claims Alice's personal wish AND Carol claims Alice's subgroup wish!
    let ghost s_before = state@;
    let prev_before = state.preview_delete_group(alice, group1);
    assert(prev_before.is_ok());

    let r = state.claim_present(bob, g1_alice_wish);
    assert(r.is_ok());
    let ghost s_mid = state@;
    let r = state.claim_present(carol, g1_sg_wish);
    assert(r.is_ok());
    let ghost s_after = state@;

    let prev_after = state.preview_delete_group(alice, group1);
    assert(prev_after.is_ok());
    proof {
        lemma_claim_present_differs_only_in_claim_status(s_before, bob, g1_alice_wish);
        lemma_delete_group_preview_non_interference(s_before, s_mid, g1_alice_wish, alice, group1);
        lemma_claim_present_differs_only_in_claim_status(s_mid, carol, g1_sg_wish);
        lemma_delete_group_preview_non_interference(s_mid, s_after, g1_sg_wish, alice, group1);
        assert(prev_before.unwrap()@ == prev_after.unwrap()@);
    }
    assert(prev_before.unwrap() == prev_after.unwrap());
}

fn setup_two_groups_group1() -> (res: ExecSystemState)
    ensures
        res.exec_wf(),
        res@.groups.contains_key(101),
        res@.groups[101].created_by == 1,
        res@.groups[101].members.contains(1),
        !res@.groups.contains_key(102),
        res@.managed_persons.contains_key(201),
        res@.managed_persons[201].group_id == 101,
        !res@.managed_persons.contains_key(202),
        res@.subgroups.contains_key(301),
        res@.subgroups[301].group_id == 101,
        !res@.subgroups.contains_key(302),
        res@.presents.contains_key(1101),
        res@.presents[1101].group_id == 101,
        !res@.presents.contains_key(1201),
        res@.budgets.contains_key((101, 1)),
{
    let alice: UserId = 1;
    let group1: GroupId = 101;
    let g1_child: ManagedPersonId = 201;
    let g1_sg: SubgroupId = 301;
    let g1_wish: PresentId = 1101;

    let mut state = ExecSystemState::new();
    let r = state.create_group(group1, alice);
    assert(r.is_ok());
    let r = state.create_managed_person(alice, group1, g1_child, true, false, true);
    assert(r.is_ok());
    let r = state.create_subgroup(alice, group1, g1_sg);
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        g1_wish,
        group1,
        RecipientTarget::ManagedPerson(g1_child),
        10,
        Some(3_000),
    );
    assert(r.is_ok());
    let r = state.set_total_budget(alice, group1, alice, Some(20_000));
    assert(r.is_ok());
    state
}

fn setup_two_groups_group2(state: &mut ExecSystemState)
    requires
        old(state).exec_wf(),
        old(state)@.groups.contains_key(101),
        old(state)@.groups[101].created_by == 1,
        old(state)@.groups[101].members.contains(1),
        !old(state)@.groups.contains_key(102),
        old(state)@.managed_persons.contains_key(201),
        old(state)@.managed_persons[201].group_id == 101,
        !old(state)@.managed_persons.contains_key(202),
        old(state)@.subgroups.contains_key(301),
        old(state)@.subgroups[301].group_id == 101,
        !old(state)@.subgroups.contains_key(302),
        old(state)@.presents.contains_key(1101),
        old(state)@.presents[1101].group_id == 101,
        !old(state)@.presents.contains_key(1201),
        old(state)@.budgets.contains_key((101, 1)),
    ensures
        final(state).exec_wf(),
        final(state)@.groups.contains_key(101),
        final(state)@.groups[101].created_by == 1,
        final(state)@.groups[101].members.contains(1),
        final(state)@.groups.contains_key(102),
        final(state)@.groups[102].created_by == 2,
        final(state)@.groups[102].members.contains(1),
        final(state)@.groups[102].members.contains(2),
        final(state)@.managed_persons.contains_key(201),
        final(state)@.managed_persons[201].group_id == 101,
        final(state)@.managed_persons.contains_key(202),
        final(state)@.managed_persons[202].group_id == 102,
        final(state)@.subgroups.contains_key(301),
        final(state)@.subgroups[301].group_id == 101,
        final(state)@.subgroups.contains_key(302),
        final(state)@.subgroups[302].group_id == 102,
        final(state)@.presents.contains_key(1101),
        final(state)@.presents[1101].group_id == 101,
        final(state)@.presents.contains_key(1201),
        final(state)@.presents[1201].group_id == 102,
        final(state)@.presents[1201].target == RecipientTarget::AccountUser(2),
        final(state)@.presents[1201].claimed_by == Some(1u64),
        final(state)@.budgets.contains_key((101, 1)),
        final(state)@.budgets.contains_key((102, 2)),
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let group2: GroupId = 102;
    let g2_child: ManagedPersonId = 202;
    let g2_sg: SubgroupId = 302;
    let g2_wish: PresentId = 1201;

    let r = state.create_group(group2, bob);
    assert(r.is_ok());
    let r = state.join_group(group2, alice);
    assert(r.is_ok());
    let r = state.create_managed_person(bob, group2, g2_child, true, false, true);
    assert(r.is_ok());
    let r = state.create_subgroup(bob, group2, g2_sg);
    assert(r.is_ok());
    let r = state.add_present(
        bob,
        g2_wish,
        group2,
        RecipientTarget::AccountUser(bob),
        20,
        Some(6_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(alice, g2_wish);
    assert(r.is_ok());
    let r = state.set_total_budget(bob, group2, bob, Some(15_000));
    assert(r.is_ok());
}

fn scenario_delete_group_atomic_cleanup_and_isolation() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let group1: GroupId = 101;
    let group2: GroupId = 102;
    let g1_child: ManagedPersonId = 201;
    let g2_child: ManagedPersonId = 202;
    let g1_sg: SubgroupId = 301;
    let g2_sg: SubgroupId = 302;
    let g1_wish: PresentId = 1101;
    let g2_wish: PresentId = 1201;

    let mut state = setup_two_groups_group1();
    setup_two_groups_group2(&mut state);

    // Delete Group 1 as Alice
    let ghost s_before_delete = state@;
    let r_del = state.delete_group(alice, group1);
    assert(r_del.is_ok());

    // Complete cleanup of Group 1 (zero orphans)
    let r_del_again = state.preview_delete_group(alice, group1);
    assert(r_del_again == Err(ProtocolError::GroupNotFound));
    let g1_p_view = state.project_present(g1_wish, alice);
    assert(g1_p_view.is_none());
    let g1_b_view = state.view_budget(group1, alice, alice);
    assert(g1_b_view.is_none());

    // 100% intact preservation of Group 2
    let g2_p_view = state.project_present(g2_wish, alice);
    assert(g2_p_view.is_some());
    assert(g2_p_view.unwrap().claimed_by == Some(alice));
    let g2_b_view = state.view_budget(group2, bob, bob);
    assert(g2_b_view.is_some());
    proof {
        lemma_delete_group_preserves_wf_and_isolates_other_groups(s_before_delete, alice, group1);
        assert(!state@.groups.contains_key(group1));
        assert(!state@.managed_persons.contains_key(g1_child));
        assert(!state@.subgroups.contains_key(g1_sg));
        assert(!state@.presents.contains_key(g1_wish));
        assert(!state@.budgets.contains_key((group1, alice)));
        assert(state@.groups.contains_key(group2));
        assert(state@.groups[group2] == s_before_delete.groups[group2]);
        assert(state@.managed_persons.contains_key(g2_child));
        assert(state@.subgroups.contains_key(g2_sg));
        assert(state@.presents.contains_key(g2_wish));
        assert(state@.budgets.contains_key((group2, bob)));
    }
}

fn scenario_safe_group_deletion() {
    scenario_delete_group_authorization();
    scenario_delete_group_preview_non_interference();
    scenario_delete_group_atomic_cleanup_and_isolation();
}

fn append_mail_logs(
    base: &mut Vec<MailDeliveryLogEntry>,
    extra: &Vec<MailDeliveryLogEntry>,
)
    ensures
        final(base)@ =~= old(base)@ + extra@,
{
    let mut i: usize = 0;
    while i < extra.len()
        invariant
            0 <= i <= extra.len(),
            base@ =~= old(base)@ + extra@.subrange(0, i as int),
        decreases extra.len() - i,
    {
        let entry = extra[i];
        assert(extra@.subrange(0, (i + 1) as int) =~= extra@.subrange(0, i as int).push(entry));
        base.push(entry);
        i += 1;
    }
    assert(extra@.subrange(0, extra.len() as int) =~= extra@);
}

#[verifier::rlimit(25)]
fn setup_mail_scenario_state() -> (res: ExecSystemState)
    ensures
        res.exec_wf(),
        res@.groups.contains_key(100),
        res@.groups[100].members.contains(1),
        res@.groups[100].members.contains(2),
        res@.groups[100].members.contains(3),
        res@.groups[100].members.contains(4),
        res@.subgroups.contains_key(300),
        res@.subgroups[300].group_id == 100,
        res@.subgroups[300].account_members.contains(1),
        !res@.subgroups[300].account_members.contains(2),
        !res@.subgroups[300].account_members.contains(3),
        !res@.subgroups[300].account_members.contains(4),
        res@.presents.contains_key(1001),
        res@.presents[1001].group_id == 100,
        res@.presents[1001].target == RecipientTarget::AccountUser(1),
        res@.presents[1001].claimed_by == Some(2u64),
        res@.presents.contains_key(1002),
        res@.presents[1002].group_id == 100,
        res@.presents[1002].target == RecipientTarget::Subgroup(300),
        res@.presents[1002].claimed_by == Some(2u64),
        user_mail_prefs(res@, 1) == default_mail_preferences(),
        user_mail_prefs(res@, 2) == default_mail_preferences(),
        user_mail_prefs(res@, 3) == default_mail_preferences(),
        !user_mail_prefs(res@, 4).notify_gift_coordination,
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let dave: UserId = 4;
    let circle: GroupId = 100;
    let rivera_sg: SubgroupId = 300;
    let alice_wish: PresentId = 1001;
    let rivera_wish: PresentId = 1002;

    let mut state = ExecSystemState::new();
    let r = state.create_group(circle, alice);
    assert(r.is_ok());
    let r = state.join_group(circle, bob);
    assert(r.is_ok());
    let r = state.join_group(circle, carol);
    assert(r.is_ok());
    let r = state.join_group(circle, dave);
    assert(r.is_ok());
    let r = state.create_subgroup(alice, circle, rivera_sg);
    assert(r.is_ok());
    let r = state.assign_member_to_subgroup(alice, circle, rivera_sg, alice);
    assert(r.is_ok());

    let r = state.add_present(
        alice,
        alice_wish,
        circle,
        RecipientTarget::AccountUser(alice),
        10,
        Some(4_500),
    );
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        rivera_wish,
        circle,
        RecipientTarget::Subgroup(rivera_sg),
        20,
        Some(9_000),
    );
    assert(r.is_ok());

    // Dave opts out of gift coordination emails; Bob & Carol keep defaults (all enabled).
    let dave_prefs = MailPreferences {
        all_emails_enabled: true,
        notify_invites_and_membership: true,
        notify_wishlist_updates: true,
        notify_gift_coordination: false,
        notify_circle_lifecycle: true,
    };
    state.set_mail_preferences(dave, dave_prefs);

    // Bob claims both Alice's personal wish and the Rivera subgroup shared wish.
    let r = state.claim_present(bob, alice_wish);
    assert(r.is_ok());
    let r = state.claim_present(bob, rivera_wish);
    assert(r.is_ok());
    state
}

/// Concrete verified scenario demonstrating Third-Party Email Surprise Shield:
/// Alice (member of the Rivera subgroup), Bob (active buyer of Alice's personal
/// and Rivera subgroup wishes), Carol (other circle member, opted in), and
/// Dave (other circle member, opted out of gift coordination).
/// When Alice edits her claimed wish or Bob releases a claim, Bob/Carol are
/// notified per preferences while Dave is skipped per opt-out, Alice is NEVER
/// notified, and Alice's personal mail delivery log view is 100% unchanged!
fn scenario_third_party_mail_surprise_shield() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let dave: UserId = 4;
    let circle: GroupId = 100;
    let alice_wish: PresentId = 1001;
    let rivera_wish: PresentId = 1002;

    let mut state = setup_mail_scenario_state();

    // Seed delivery log with a non-claim entry belonging to Alice (e.g., TestEmail).
    let mut all_logs: Vec<MailDeliveryLogEntry> = Vec::new();
    all_logs.push(MailDeliveryLogEntry {
        owner: alice,
        group_id: circle,
        kind: MailEventKind::TestEmail,
        reveals_claim_info: false,
        subject_present: None,
    });
    let alice_log_before = exec_personal_mail_log_view(&all_logs, alice);
    proof {
        assert(all_logs@.len() == 1);
        assert(all_logs@.drop_last() =~= Seq::<MailDeliveryLogEntry>::empty());
        assert(all_logs@.last().owner == alice);
        assert(personal_mail_log_view(all_logs@.drop_last(), alice)
            =~= Seq::<MailDeliveryLogEntry>::empty());
    }
    assert(alice_log_before.len() == 1);

    // 1. Alice edits her claimed personal wish: Bob is notified, Alice is NEVER notified.
    let edit_recipients = state.exec_select_mail_recipients_for_present_event(
        alice,
        alice_wish,
        MailEventKind::ClaimedWishEdited,
    );
    assert(edit_recipients@.to_set().contains(bob));
    assert(!edit_recipients@.to_set().contains(alice));
    assert(!edit_recipients@.to_set().contains(carol));
    assert(!edit_recipients@.to_set().contains(dave));

    let edit_logs = state.exec_emit_present_event_mail_logs(
        alice,
        alice_wish,
        MailEventKind::ClaimedWishEdited,
    );
    let ghost base_logs_1 = all_logs@;
    append_mail_logs(&mut all_logs, &edit_logs);
    proof {
        assert(is_recipient(state@, state@.presents[alice_wish], alice));
        assert forall|i: int| 0 <= i < edit_logs@.len() implies (#[trigger] edit_logs@[i]).owner != alice by {
            assert(mail_recipients_for_present_event(
                state@,
                alice,
                alice_wish,
                MailEventKind::ClaimedWishEdited,
            ).contains(edit_logs@[i].owner));
        }
        lemma_personal_mail_log_view_no_owner(edit_logs@, alice);
        lemma_personal_mail_log_view_concat(base_logs_1, edit_logs@, alice);
    }
    let alice_log_after_edit = exec_personal_mail_log_view(&all_logs, alice);
    assert(alice_log_after_edit@ == alice_log_before@);
    let r_edit = state.edit_present(alice, alice_wish, 11, Some(4_800));
    assert(r_edit.is_ok());

    // 2. Alice edits the claimed Rivera subgroup wish: Bob is notified, Alice (subgroup recipient!) is NEVER notified.
    let sg_edit_recipients = state.exec_select_mail_recipients_for_present_event(
        alice,
        rivera_wish,
        MailEventKind::ClaimedWishEdited,
    );
    assert(sg_edit_recipients@.to_set().contains(bob));
    assert(!sg_edit_recipients@.to_set().contains(alice));

    let sg_edit_logs = state.exec_emit_present_event_mail_logs(
        alice,
        rivera_wish,
        MailEventKind::ClaimedWishEdited,
    );
    let ghost base_logs_2 = all_logs@;
    append_mail_logs(&mut all_logs, &sg_edit_logs);
    proof {
        assert(is_recipient(state@, state@.presents[rivera_wish], alice));
        assert forall|i: int| 0 <= i < sg_edit_logs@.len() implies (#[trigger] sg_edit_logs@[i]).owner != alice by {
            assert(mail_recipients_for_present_event(
                state@,
                alice,
                rivera_wish,
                MailEventKind::ClaimedWishEdited,
            ).contains(sg_edit_logs@[i].owner));
        }
        lemma_personal_mail_log_view_no_owner(sg_edit_logs@, alice);
        lemma_personal_mail_log_view_concat(base_logs_2, sg_edit_logs@, alice);
    }
    let alice_log_after_sg_edit = exec_personal_mail_log_view(&all_logs, alice);
    assert(alice_log_after_sg_edit@ == alice_log_before@);

    // 3. Bob releases his claim on the Rivera subgroup wish:
    //    Carol IS notified, Dave is skipped (opted out), Bob is skipped (actor),
    //    and Alice (Rivera subgroup recipient!) is NEVER notified!
    let rel_recipients = state.exec_select_mail_recipients_for_present_event(
        bob,
        rivera_wish,
        MailEventKind::ClaimReleased,
    );
    assert(rel_recipients@.to_set().contains(carol));
    assert(!rel_recipients@.to_set().contains(alice));
    assert(!rel_recipients@.to_set().contains(bob));
    assert(!rel_recipients@.to_set().contains(dave));

    let rel_logs = state.exec_emit_present_event_mail_logs(
        bob,
        rivera_wish,
        MailEventKind::ClaimReleased,
    );
    let ghost base_logs_3 = all_logs@;
    append_mail_logs(&mut all_logs, &rel_logs);
    proof {
        assert(is_recipient(state@, state@.presents[rivera_wish], alice));
        assert forall|i: int| 0 <= i < rel_logs@.len() implies (#[trigger] rel_logs@[i]).owner != alice by {
            assert(mail_recipients_for_present_event(
                state@,
                bob,
                rivera_wish,
                MailEventKind::ClaimReleased,
            ).contains(rel_logs@[i].owner));
        }
        lemma_personal_mail_log_view_no_owner(rel_logs@, alice);
        lemma_personal_mail_log_view_concat(base_logs_3, rel_logs@, alice);
    }
    let alice_log_after_release = exec_personal_mail_log_view(&all_logs, alice);
    assert(alice_log_after_release@ == alice_log_before@);

    let r_unclaim = state.unclaim_present(bob, rivera_wish);
    assert(r_unclaim.is_ok());

    // Confirm Bob's opt-out gate respects master toggle and category flags directly.
    let muted_prefs = MailPreferences {
        all_emails_enabled: false,
        notify_invites_and_membership: true,
        notify_wishlist_updates: true,
        notify_gift_coordination: true,
        notify_circle_lifecycle: true,
    };
    let muted_rel = exec_should_deliver_auto_mail(muted_prefs, MailEventKind::ClaimReleased);
    assert(!muted_rel);
    let muted_wish = exec_should_deliver_auto_mail(muted_prefs, MailEventKind::WishAdded);
    assert(!muted_wish);
    let muted_del = exec_should_deliver_auto_mail(muted_prefs, MailEventKind::GroupDeleted);
    assert(!muted_del);
}

fn setup_group_admins_scenario_state() -> (res: ExecSystemState)
    ensures
        res.exec_wf(),
        res@.groups.contains_key(100),
        res@.groups[100].created_by == 1,
        res@.groups[100].members.contains(1),
        res@.groups[100].members.contains(2),
        res@.groups[100].members.contains(3),
        is_group_admin(res@.groups[100], 1),
        is_group_admin(res@.groups[100], 2),
        !is_group_admin(res@.groups[100], 3),
        !can_reveal_own_claims(res@.groups[100], 1),
        !can_reveal_own_claims(res@.groups[100], 2),
        !can_reveal_own_claims(res@.groups[100], 3),
        res@.subgroups == Map::<SubgroupId, Subgroup>::empty(),
        res@.presents.dom() =~= Set::empty().insert(1001u64),
        res@.presents.contains_key(1001),
        res@.presents[1001].group_id == 100,
        res@.presents[1001].target == RecipientTarget::AccountUser(1),
        res@.presents[1001].claimed_by == Some(3u64),
        res@.presents[1001].purchased,
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let circle: GroupId = 100;
    let alice_wish: PresentId = 1001;

    let mut state = ExecSystemState::new();
    let r = state.create_group(circle, alice);
    assert(r.is_ok());
    // Creator Alice starts as admin with Surprise Shield strictly ON (hidden by default).
    assert(is_group_admin(state@.groups[circle], alice));
    assert(!can_reveal_own_claims(state@.groups[circle], alice));

    let r = state.join_group(circle, bob);
    assert(r.is_ok());
    // Alice promotes Bob to admin -> Bob starts with reveal == false (blind!).
    let r = state.exec_set_member_admin(alice, circle, bob, true);
    assert(r.is_ok());
    assert(is_group_admin(state@.groups[circle], bob));
    assert(!can_reveal_own_claims(state@.groups[circle], bob));

    // Bob (now admin) directly adds Carol and adds a wish for Alice.
    let r = state.exec_admin_add_member(bob, circle, carol);
    assert(r.is_ok());
    assert(!is_group_admin(state@.groups[circle], carol));
    let r = state.exec_admin_add_present_for_member(bob, alice_wish, circle, alice, 42, Some(7_500));
    assert(r.is_ok());

    // Carol claims & purchases Alice's wish.
    let r = state.claim_present(carol, alice_wish);
    assert(r.is_ok());
    let r = state.mark_purchased(carol, alice_wish, true);
    assert(r.is_ok());
    state
}

/// Concrete verified scenario demonstrating Group Admins & Per-Admin Hide/Unhide Toggle:
/// - Alice (creator) promotes Bob to admin -> Bob starts hidden (`reveal == false`).
/// - Bob directly adds Carol (`exec_admin_add_member`) and adds a wish for Alice
///   (`exec_admin_add_present_for_member`).
/// - Carol claims & purchases Alice's wish.
/// - Alice (hidden) sees `None, None`; Alice unhides -> sees `Some(Carol), Some(true)`;
///   Bob (still hidden) & Carol (non-admin) remain strictly unaffected; Alice still cannot
///   self-claim; Alice re-hides -> sees `None, None` again.
/// - Bob unhides, then Alice demotes Bob -> Bob's `reveal` is atomically cleared and Bob
///   can no longer toggle reveal (`Err(Forbidden)`). Creator Alice can never be demoted.
fn scenario_group_admins_and_reveal_toggle() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let circle: GroupId = 100;
    let alice_wish: PresentId = 1001;

    let mut state = setup_group_admins_scenario_state();

    // 1. Alice (hidden) sees None, None on her own wishlist item.
    let alice_hidden_view = state.exec_project_my_wishlist_item(alice, alice_wish);
    assert(alice_hidden_view == Some(RecipientWishlistItemView {
        present_id: alice_wish,
        revealed_claimed_by: None,
        revealed_purchased: None,
    }));

    // 2. Non-admin Carol can NEVER toggle reveal (Forbidden).
    let r_carol_toggle = state.exec_set_admin_reveal_own_claims(carol, circle, true);
    assert(r_carol_toggle == Err(ProtocolError::Forbidden));

    // 3. Alice unhides -> sees Some(Carol), Some(true); Bob & Carol remain strictly unaffected.
    let r_unhide = state.exec_set_admin_reveal_own_claims(alice, circle, true);
    assert(r_unhide.is_ok());
    assert(can_reveal_own_claims(state@.groups[circle], alice));
    assert(!can_reveal_own_claims(state@.groups[circle], bob));
    assert(!can_reveal_own_claims(state@.groups[circle], carol));
    let alice_revealed_view = state.exec_project_my_wishlist_item(alice, alice_wish);
    assert(alice_revealed_view == Some(RecipientWishlistItemView {
        present_id: alice_wish,
        revealed_claimed_by: Some(carol),
        revealed_purchased: Some(true),
    }));
    // Even while unhidden, Alice still cannot self-claim her own wish!
    let r_self_claim = state.claim_present(alice, alice_wish);
    assert(r_self_claim == Err(ProtocolError::SelfActionForbidden));

    // 4. Alice re-hides -> sees None, None again!
    let r_rehide = state.exec_set_admin_reveal_own_claims(alice, circle, false);
    assert(r_rehide.is_ok());
    let alice_rehidden_view = state.exec_project_my_wishlist_item(alice, alice_wish);
    assert(alice_rehidden_view == Some(RecipientWishlistItemView {
        present_id: alice_wish,
        revealed_claimed_by: None,
        revealed_purchased: None,
    }));

    // 5. Bob cannot demote creator Alice (Forbidden).
    let r_demote_creator = state.exec_set_member_admin(bob, circle, alice, false);
    assert(r_demote_creator == Err(ProtocolError::Forbidden));

    // 6. Bob unhides, then Alice demotes Bob -> Bob's reveal is atomically cleared and
    //    Bob can no longer toggle reveal (Forbidden)!
    let r_bob_unhide = state.exec_set_admin_reveal_own_claims(bob, circle, true);
    assert(r_bob_unhide.is_ok());
    assert(can_reveal_own_claims(state@.groups[circle], bob));

    let r_demote_bob = state.exec_set_member_admin(alice, circle, bob, false);
    assert(r_demote_bob.is_ok());
    assert(!is_group_admin(state@.groups[circle], bob));
    assert(!state@.groups[circle].admin_reveal_own_claims.contains(bob));
    assert(!can_reveal_own_claims(state@.groups[circle], bob));

    let r_bob_toggle_after = state.exec_set_admin_reveal_own_claims(bob, circle, true);
    assert(r_bob_toggle_after == Err(ProtocolError::Forbidden));

    scenario_admin_manage_member_and_subgroup_wishes();
}

/// Concrete verified scenario demonstrating admin management of both `AccountUser`
/// and `Subgroup` wishes while preserving `wf` and recipient Surprise-Shield blindness:
/// - Active admin Bob edits & deletes Alice's `AccountUser(alice)` wish AND a
///   `Subgroup(smith_sg)` wish created by Alice (even though Bob is neither recipient
///   nor creator), preserving Carol's claim and Alice's hidden blindness.
/// - Non-admin Carol (and demoted Bob) are rejected with `Err(NotRecipient)`.
#[verifier::rlimit(25)]
fn scenario_admin_manage_member_and_subgroup_wishes() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let circle: GroupId = 100;
    let smith_sg: SubgroupId = 300;
    let alice_wish: PresentId = 1001;
    let sg_wish: PresentId = 1002;

    let mut state = setup_group_admins_scenario_state();
    let r = state.create_subgroup(alice, circle, smith_sg);
    assert(r.is_ok());
    let r = state.assign_member_to_subgroup(alice, circle, smith_sg, alice);
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        sg_wish,
        circle,
        RecipientTarget::Subgroup(smith_sg),
        88,
        Some(12_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(carol, sg_wish);
    assert(r.is_ok());

    // Non-admin Carol cannot edit or delete Alice's AccountUser wish OR Smith Subgroup wish.
    let r_c1 = state.edit_present(carol, alice_wish, 99, Some(1_000));
    assert(r_c1 == Err(ProtocolError::NotRecipient));
    let r_c2 = state.remove_present(carol, alice_wish);
    assert(r_c2 == Err(ProtocolError::NotRecipient));
    let r_c3 = state.edit_present(carol, sg_wish, 99, Some(1_000));
    assert(r_c3 == Err(ProtocolError::NotRecipient));
    let r_c4 = state.remove_present(carol, sg_wish);
    assert(r_c4 == Err(ProtocolError::NotRecipient));

    // Active admin Bob CAN edit Alice's claimed AccountUser wish AND Smith Subgroup wish,
    // preserving Carol's claim/purchase AND Alice's strict Surprise-Shield blindness!
    let r_edit_acct = state.edit_present(bob, alice_wish, 43, Some(7_900));
    assert(r_edit_acct.is_ok());
    assert(state@.presents[alice_wish].claimed_by == Some(carol));
    assert(state@.presents[alice_wish].purchased);
    let alice_acct_view = state.exec_project_my_wishlist_item(alice, alice_wish);
    assert(alice_acct_view == Some(RecipientWishlistItemView {
        present_id: alice_wish,
        revealed_claimed_by: None,
        revealed_purchased: None,
    }));

    let r_edit_sg = state.edit_present(bob, sg_wish, 89, Some(12_500));
    assert(r_edit_sg.is_ok());
    assert(state@.presents[sg_wish].claimed_by == Some(carol));
    let alice_sg_view = state.exec_project_my_wishlist_item(alice, sg_wish);
    assert(alice_sg_view == Some(RecipientWishlistItemView {
        present_id: sg_wish,
        revealed_claimed_by: None,
        revealed_purchased: None,
    }));

    // Active admin Bob CAN delete the Subgroup wish while preserving wf.
    let r_del_sg = state.remove_present(bob, sg_wish);
    assert(r_del_sg.is_ok());

    // After Alice demotes Bob, Bob can NO LONGER edit or delete Alice's AccountUser wish!
    let r_demote = state.exec_set_member_admin(alice, circle, bob, false);
    assert(r_demote.is_ok());
    let r_b1 = state.edit_present(bob, alice_wish, 44, Some(8_000));
    assert(r_b1 == Err(ProtocolError::NotRecipient));
    let r_b2 = state.remove_present(bob, alice_wish);
    assert(r_b2 == Err(ProtocolError::NotRecipient));
}

/// Helper step 1 of `setup_compliance_scenario_state`: creates `shared_group` (100),
/// promotes Bob to admin, enables Alice's `admin_reveal_own_claims`, creates COPPA minor Mia,
/// and assigns Alice to `smith_sg` (300).
fn setup_compliance_shared_group() -> (res: ExecSystemState)
    ensures
        res.exec_wf(),
        res@.groups.contains_key(100),
        res@.groups[100].created_by == 1,
        res@.groups[100].members == Set::empty().insert(1u64).insert(2u64).insert(3u64),
        res@.groups[100].admins == Set::empty().insert(1u64).insert(2u64),
        can_reveal_own_claims(res@.groups[100], 1),
        !res@.groups.contains_key(101),
        !res@.groups.contains_key(102),
        !res@.groups.contains_key(103),
        res@.managed_persons.contains_key(200),
        res@.managed_persons[200].group_id == 100,
        res@.managed_persons[200].created_by == 1,
        res@.managed_persons[200].is_minor,
        !res@.managed_persons[200].has_email,
        res@.managed_persons[200].parental_consent_attested,
        !res@.managed_persons.contains_key(201),
        !res@.managed_persons.contains_key(202),
        res@.subgroups.contains_key(300),
        res@.subgroups[300].group_id == 100,
        res@.subgroups[300].account_members == Set::empty().insert(1u64),
        res@.presents == Map::<PresentId, Present>::empty(),
        res@.budgets == Map::<(GroupId, UserId), BudgetPlan>::empty(),
        res@.consents == Map::<UserId, ConsentRecord>::empty(),
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let shared_group: GroupId = 100;
    let child_mia: ManagedPersonId = 200;
    let smith_sg: SubgroupId = 300;

    let mut state = ExecSystemState::new();
    let r = state.create_group(shared_group, alice);
    assert(r.is_ok());
    let r = state.join_group(shared_group, bob);
    assert(r.is_ok());
    let r = state.join_group(shared_group, carol);
    assert(r.is_ok());
    let r = state.exec_set_member_admin(alice, shared_group, bob, true);
    assert(r.is_ok());
    let r = state.exec_set_admin_reveal_own_claims(alice, shared_group, true);
    assert(r.is_ok());
    let r = state.create_managed_person(alice, shared_group, child_mia, true, false, true);
    assert(r.is_ok());
    let r = state.create_subgroup(alice, shared_group, smith_sg);
    assert(r.is_ok());
    let r = state.assign_member_to_subgroup(alice, shared_group, smith_sg, alice);
    assert(r.is_ok());
    state
}

/// Helper step 2 of `setup_compliance_scenario_state`: populates `alice_wish` (1001),
/// `sg_wish` (1002), and `bob_wish` (1003) with claims & purchases in `shared_group` (100).
fn setup_compliance_shared_wishes(state: &mut ExecSystemState)
    requires
        old(state).exec_wf(),
        old(state)@.groups.contains_key(100),
        old(state)@.groups[100].created_by == 1,
        old(state)@.groups[100].members == Set::empty().insert(1u64).insert(2u64).insert(3u64),
        old(state)@.groups[100].admins == Set::empty().insert(1u64).insert(2u64),
        can_reveal_own_claims(old(state)@.groups[100], 1),
        old(state)@.subgroups.contains_key(300),
        old(state)@.subgroups[300].group_id == 100,
        old(state)@.subgroups[300].account_members == Set::empty().insert(1u64),
        old(state)@.presents == Map::<PresentId, Present>::empty(),
    ensures
        final(state).exec_wf(),
        final(state)@.groups == old(state)@.groups,
        final(state)@.managed_persons == old(state)@.managed_persons,
        final(state)@.subgroups == old(state)@.subgroups,
        final(state)@.budgets == old(state)@.budgets,
        final(state)@.consents == old(state)@.consents,
        final(state)@.presents.contains_key(1001),
        final(state)@.presents[1001].group_id == 100,
        final(state)@.presents[1001].target == RecipientTarget::AccountUser(1),
        final(state)@.presents[1001].claimed_by == Some(3u64),
        final(state)@.presents[1001].purchased,
        final(state)@.presents.contains_key(1002),
        final(state)@.presents[1002].group_id == 100,
        final(state)@.presents[1002].target == RecipientTarget::Subgroup(300),
        final(state)@.presents[1002].created_by == 1,
        final(state)@.presents[1002].claimed_by == Some(3u64),
        final(state)@.presents[1002].purchased,
        final(state)@.presents.contains_key(1003),
        final(state)@.presents[1003].group_id == 100,
        final(state)@.presents[1003].target == RecipientTarget::AccountUser(2),
        final(state)@.presents[1003].claimed_by == Some(1u64),
        final(state)@.presents[1003].purchased,
        !final(state)@.presents.contains_key(1004),
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let shared_group: GroupId = 100;
    let smith_sg: SubgroupId = 300;
    let alice_wish: PresentId = 1001;
    let sg_wish: PresentId = 1002;
    let bob_wish: PresentId = 1003;

    let r = state.add_present(
        alice,
        alice_wish,
        shared_group,
        RecipientTarget::AccountUser(alice),
        11,
        Some(5_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(carol, alice_wish);
    assert(r.is_ok());
    let r = state.mark_purchased(carol, alice_wish, true);
    assert(r.is_ok());
    let r = state.add_present(
        alice,
        sg_wish,
        shared_group,
        RecipientTarget::Subgroup(smith_sg),
        22,
        Some(9_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(carol, sg_wish);
    assert(r.is_ok());
    let r = state.mark_purchased(carol, sg_wish, true);
    assert(r.is_ok());
    let r = state.add_present(
        bob,
        bob_wish,
        shared_group,
        RecipientTarget::AccountUser(bob),
        33,
        Some(4_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(alice, bob_wish);
    assert(r.is_ok());
    let r = state.mark_purchased(alice, bob_wish, true);
    assert(r.is_ok());
}

/// Helper step 3 of `setup_compliance_scenario_state`: creates `member_only_group` (101),
/// `solo_group` (102), `unrelated_group` (103) with `dave_wish` (1004), and private budgets.
fn setup_compliance_other_groups(state: &mut ExecSystemState)
    requires
        old(state).exec_wf(),
        old(state)@.groups.contains_key(100),
        old(state)@.groups[100].members.contains(1),
        old(state)@.groups[100].members.contains(2),
        !old(state)@.groups.contains_key(101),
        !old(state)@.groups.contains_key(102),
        !old(state)@.groups.contains_key(103),
        !old(state)@.presents.contains_key(1004),
    ensures
        final(state).exec_wf(),
        final(state)@.managed_persons == old(state)@.managed_persons,
        final(state)@.subgroups == old(state)@.subgroups,
        final(state)@.consents == old(state)@.consents,
        final(state)@.groups.contains_key(100),
        final(state)@.groups[100] == old(state)@.groups[100],
        final(state)@.groups.contains_key(101),
        final(state)@.groups[101].created_by == 1,
        final(state)@.groups[101].members == Set::empty().insert(1u64).insert(3u64),
        final(state)@.groups[101].admins == Set::empty().insert(1u64),
        final(state)@.groups.contains_key(102),
        final(state)@.groups[102].members == Set::empty().insert(1u64),
        final(state)@.groups.contains_key(103),
        !final(state)@.groups[103].members.contains(1),
        forall|p_id: PresentId|
            #[trigger] old(state)@.presents.contains_key(p_id)
                ==> final(state)@.presents.contains_key(p_id)
                    && final(state)@.presents[p_id] == old(state)@.presents[p_id],
        final(state)@.presents.contains_key(1004),
        final(state)@.presents[1004].group_id == 103,
        final(state)@.presents[1004].claimed_by == Some(3u64),
        final(state)@.budgets.contains_key((100, 1)),
        final(state)@.budgets.contains_key((100, 2)),
        final(state)@.budgets.contains_key((102, 1)),
        final(state)@.budgets.contains_key((103, 4)),
{
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let dave: UserId = 4;
    let shared_group: GroupId = 100;
    let member_only_group: GroupId = 101;
    let solo_group: GroupId = 102;
    let unrelated_group: GroupId = 103;
    let dave_wish: PresentId = 1004;

    let r = state.create_group(member_only_group, alice);
    assert(r.is_ok());
    let r = state.join_group(member_only_group, carol);
    assert(r.is_ok());
    let r = state.create_group(solo_group, alice);
    assert(r.is_ok());
    let r = state.create_group(unrelated_group, dave);
    assert(r.is_ok());
    let r = state.join_group(unrelated_group, carol);
    assert(r.is_ok());
    let r = state.add_present(
        dave,
        dave_wish,
        unrelated_group,
        RecipientTarget::AccountUser(dave),
        44,
        Some(6_000),
    );
    assert(r.is_ok());
    let r = state.claim_present(carol, dave_wish);
    assert(r.is_ok());
    let r = state.set_total_budget(alice, shared_group, alice, Some(25_000));
    assert(r.is_ok());
    let r = state.set_total_budget(bob, shared_group, bob, Some(30_000));
    assert(r.is_ok());
    let r = state.set_total_budget(alice, solo_group, alice, Some(10_000));
    assert(r.is_ok());
    let r = state.set_total_budget(dave, unrelated_group, dave, Some(15_000));
    assert(r.is_ok());
}

/// Complete setup for `scenario_multicountry_compliance_lifecycle` combining the 3 modular steps.
fn setup_compliance_scenario_state() -> (res: ExecSystemState)
    ensures
        res.exec_wf(),
        res@.groups.contains_key(100),
        res@.groups[100].created_by == 1,
        res@.groups[100].members.contains(1),
        res@.groups[100].members.contains(2),
        res@.groups[100].members.contains(3),
        res@.groups[100].admins == Set::empty().insert(1u64).insert(2u64),
        is_group_admin(res@.groups[100], 2),
        can_reveal_own_claims(res@.groups[100], 1),
        res@.groups.contains_key(101),
        res@.groups[101].created_by == 1,
        res@.groups[101].members == Set::empty().insert(1u64).insert(3u64),
        res@.groups[101].admins == Set::empty().insert(1u64),
        res@.groups.contains_key(102),
        res@.groups[102].members == Set::empty().insert(1u64),
        res@.groups.contains_key(103),
        !res@.groups[103].members.contains(1),
        res@.managed_persons.contains_key(200),
        res@.managed_persons[200].group_id == 100,
        res@.managed_persons[200].created_by == 1,
        res@.managed_persons[200].is_minor,
        !res@.managed_persons[200].has_email,
        res@.managed_persons[200].parental_consent_attested,
        res@.subgroups.contains_key(300),
        res@.subgroups[300].group_id == 100,
        res@.subgroups[300].account_members.contains(1),
        res@.presents.contains_key(1001),
        res@.presents[1001].group_id == 100,
        res@.presents[1001].target == RecipientTarget::AccountUser(1),
        res@.presents[1001].claimed_by == Some(3u64),
        res@.presents[1001].purchased,
        res@.presents.contains_key(1002),
        res@.presents[1002].group_id == 100,
        res@.presents[1002].target == RecipientTarget::Subgroup(300),
        res@.presents[1002].created_by == 1,
        res@.presents[1002].claimed_by == Some(3u64),
        res@.presents[1002].purchased,
        res@.presents.contains_key(1003),
        res@.presents[1003].group_id == 100,
        res@.presents[1003].target == RecipientTarget::AccountUser(2),
        res@.presents[1003].claimed_by == Some(1u64),
        res@.presents[1003].purchased,
        res@.presents.contains_key(1004),
        res@.presents[1004].group_id == 103,
        res@.presents[1004].claimed_by == Some(3u64),
        res@.budgets.contains_key((100, 1)),
        res@.budgets.contains_key((100, 2)),
        res@.budgets.contains_key((102, 1)),
        res@.budgets.contains_key((103, 4)),
        !res@.consents.contains_key(1),
        !res@.consents.contains_key(2),
        !res@.managed_persons.contains_key(201),
        !res@.managed_persons.contains_key(202),
{
    let mut state = setup_compliance_shared_group();
    setup_compliance_shared_wishes(&mut state);
    setup_compliance_other_groups(&mut state);
    state
}

/// Concrete verified scenario demonstrating the complete Multi-Country Compliance lifecycle:
/// 1. Default-deny & 180-day TTL expiry + unconditional GPC suppression (`exec_record_consent`,
///    `exec_consent_allows_external_media`).
/// 2. COPPA / GDPR Art. 8 minor rejection (email or missing parental consent) and acceptance
///    (`exec_check_coppa_minor`, `create_managed_person`, `update_managed_person`).
/// 3. GDPR Art. 15(4) DSAR export blindness (`exec_export_user_data`): even when admin Alice has
///    `admin_reveal_own_claims` enabled and sees Carol's claim on `exec_project_my_wishlist_item`,
///    her portable export strictly redacts BOTH her personal wish AND subgroup wish!
/// 4. GDPR Art. 17 complete erasure (`exec_erase_user_account`): solo group deleted, shared group
///    transfers creator to remaining admin Bob with `created_by` scrubbed, member-only group
///    transfers creator to Carol and promotes Carol to admin, Alice's claim on Bob's wish released
///    (`purchased == false`), unrelated group & other users 100% preserved, and ZERO residuals!
fn scenario_multicountry_compliance_lifecycle() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let dave: UserId = 4;
    let shared_group: GroupId = 100;
    let member_only_group: GroupId = 101;
    let solo_group: GroupId = 102;
    let unrelated_group: GroupId = 103;
    let child_mia: ManagedPersonId = 200;
    let bad_minor_email: ManagedPersonId = 201;
    let bad_minor_unattested: ManagedPersonId = 202;
    let smith_sg: SubgroupId = 300;
    let alice_wish: PresentId = 1001;
    let sg_wish: PresentId = 1002;
    let bob_wish: PresentId = 1003;
    let dave_wish: PresentId = 1004;
    let t0: u64 = 1_700_000_000;

    let mut state = setup_compliance_scenario_state();

    // 1. Consent default-deny, GPC unconditional suppression, and 180-day TTL expiry.
    let alice_ext_0 = state.exec_consent_allows_external_media(alice, t0);
    assert(!alice_ext_0);
    let alice_pref_0 = state.exec_consent_allows_preferences(alice, t0);
    assert(!alice_pref_0);

    // Alice requests preferences=true & external_media=true, but browser sends Sec-GPC: 1!
    let r_gpc = state.exec_record_consent(alice, true, true, true, t0);
    assert(r_gpc.is_ok());
    assert(state@.consents[alice].gpc_applied);
    let alice_ext_1 = state.exec_consent_allows_external_media(alice, t0 + 1);
    assert(!alice_ext_1);
    let alice_pref_1 = state.exec_consent_allows_preferences(alice, t0 + 1);
    assert(!alice_pref_1);

    // Bob consents without GPC -> allowed during 180-day TTL, denied at & after expiry!
    let r_bob_c = state.exec_record_consent(bob, true, true, false, t0);
    assert(r_bob_c.is_ok());
    let bob_ext_active = state.exec_consent_allows_external_media(bob, t0 + 100);
    assert(bob_ext_active);
    let bob_ext_expired = state.exec_consent_allows_external_media(bob, t0 + CONSENT_TTL_SECONDS);
    assert(!bob_ext_expired);

    // 2. COPPA / GDPR Art. 8 minor rejection & acceptance.
    let r_bad1 = state.create_managed_person(alice, shared_group, bad_minor_email, true, true, true);
    assert(r_bad1 == Err(ProtocolError::MinorPolicyViolation));
    let r_bad2 = state.create_managed_person(
        alice,
        shared_group,
        bad_minor_unattested,
        true,
        false,
        false,
    );
    assert(r_bad2 == Err(ProtocolError::MinorPolicyViolation));
    let r_bad_upd = state.update_managed_person(alice, child_mia, true, true, true);
    assert(r_bad_upd == Err(ProtocolError::MinorPolicyViolation));
    let r_ok_upd = state.update_managed_person(alice, child_mia, true, false, true);
    assert(r_ok_upd.is_ok());

    // 3. GDPR Art. 15(4) DSAR export blindness EVEN FOR AN UNHIDDEN ADMIN!
    // Admin Alice has admin_reveal_own_claims enabled so My-Wishlist reveals Carol's claim:
    let alice_ui_view = state.exec_project_my_wishlist_item(alice, alice_wish);
    assert(alice_ui_view == Some(RecipientWishlistItemView {
        present_id: alice_wish,
        revealed_claimed_by: Some(carol),
        revealed_purchased: Some(true),
    }));
    // Yet Alice's GDPR portable export STILL strictly blinds BOTH personal & subgroup wishes!
    let alice_export = state.exec_export_user_data(alice);
    proof {
        reveal(export_user_data);
    }
    assert(alice_export@.my_wishes.contains_key(alice_wish));
    assert(alice_export@.my_wishes[alice_wish].claimed_by.is_none());
    assert(!alice_export@.my_wishes[alice_wish].purchased);
    assert(alice_export@.my_wishes.contains_key(sg_wish));
    assert(alice_export@.my_wishes[sg_wish].claimed_by.is_none());
    assert(!alice_export@.my_wishes[sg_wish].purchased);
    // And Alice's export faithfully includes her own claim on bob_wish, her own consent, and her own budgets:
    assert(alice_export@.own_claims.contains_key(bob_wish));
    assert(!alice_export@.own_claims.contains_key(dave_wish));
    assert(alice_export@.consent == Some(state@.consents[alice]));
    assert(alice_export@.private_budgets.contains_key(shared_group));
    assert(alice_export@.private_budgets[shared_group].owner == alice);

    // 4. GDPR Art. 17 complete account erasure for Alice!
    let ghost pre_erase_state = state@;
    state.exec_erase_user_account(alice);
    proof {
        reveal(erase_user_account);
        reveal(surviving_groups_after_erasure);
        reveal(erased_group_new_creator);
        lemma_gdpr_art17_erasure_preserves_wf_and_leaves_zero_residuals(pre_erase_state, alice);
        lemma_gdpr_art17_erasure_preserves_other_users_and_groups(pre_erase_state, alice, bob);
        lemma_gdpr_art17_erasure_preserves_other_users_and_groups(pre_erase_state, alice, carol);
        lemma_gdpr_art17_erasure_preserves_other_users_and_groups(pre_erase_state, alice, dave);
        let rem_admins_100 = pre_erase_state.groups[shared_group].admins.remove(alice);
        assert(rem_admins_100 =~= Set::empty().insert(bob));
        assert(is_min_user(rem_admins_100, bob));
        lemma_min_user_spec(rem_admins_100);
        let rem_admins_101 = pre_erase_state.groups[member_only_group].admins.remove(alice);
        assert(rem_admins_101 =~= Set::empty());
        let rem_members_101 = pre_erase_state.groups[member_only_group].members.remove(alice);
        assert(rem_members_101 =~= Set::empty().insert(carol));
        assert(is_min_user(rem_members_101, carol));
        lemma_min_user_spec(rem_members_101);
        assert(pre_erase_state.groups[solo_group].members.remove(alice) =~= Set::empty());
    }
    // Solo group completely deleted; shared_group transferred to remaining admin Bob;
    // member_only_group transferred to Carol & Carol promoted to admin; unrelated_group untouched!
    assert(!state@.groups.contains_key(solo_group));
    assert(state@.groups.contains_key(shared_group));
    assert(state@.groups[shared_group].created_by == bob);
    assert(!state@.groups[shared_group].members.contains(alice));
    assert(!state@.groups[shared_group].admins.contains(alice));
    assert(!state@.groups[shared_group].admin_reveal_own_claims.contains(alice));
    assert(!state@.subgroups[smith_sg].account_members.contains(alice));
    assert(state@.managed_persons[child_mia].created_by == bob);
    assert(!state@.presents.contains_key(alice_wish));
    assert(state@.presents[sg_wish].created_by == bob);
    assert(state@.presents[sg_wish].claimed_by == Some(carol));
    assert(state@.presents[bob_wish].claimed_by.is_none());
    assert(!state@.presents[bob_wish].purchased);
    assert(state@.groups.contains_key(member_only_group));
    assert(state@.groups[member_only_group].created_by == carol);
    assert(is_group_admin(state@.groups[member_only_group], carol));
    assert(state@.groups.contains_key(unrelated_group));
    assert(state@.presents[dave_wish].claimed_by == Some(carol));
    assert(!state@.consents.contains_key(alice));
    assert(!state@.mail_prefs.contains_key(alice));
    assert(!state@.budgets.contains_key((shared_group, alice)));
    assert(!state@.budgets.contains_key((solo_group, alice)));
    assert(state@.consents.contains_key(bob));
    assert(state@.budgets.contains_key((shared_group, bob)));
    assert(state@.budgets.contains_key((unrelated_group, dave)));
}

// ============================================================================
// SECTION 10: GROUP STATUS PRIVACY, SMALL-N GUARD & BUDGET ISOLATION (THMS 38-39)
// ============================================================================

pub mod group_status_proofs {
    use super::*;

pub const MIN_COORDINATION_AGGREGATE_WISHES: u64 = 3;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CoordinationVisibility {
    NoEligibleWishes,
    SuppressedSmallSample,
    Aggregated,
}

pub ghost struct GroupStatusOverview {
    pub group_id: GroupId,
    pub total_wishes: nat,
    pub eligible_wish_count: nat,
    pub shielded_own_wish_count: nat,
    pub visibility: CoordinationVisibility,
    pub claimed_wish_count: Option<nat>,
    pub unclaimed_wish_count: Option<nat>,
}

pub open spec fn group_present_ids(s: SystemState, group_id: GroupId) -> Set<PresentId> {
    s.presents.dom().filter(|p_id: PresentId| s.presents[p_id].group_id == group_id)
}

pub open spec fn eligible_status_present_ids(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Set<PresentId> {
    group_present_ids(s, group_id).filter(|p_id: PresentId| !is_recipient(s, s.presents[p_id], viewer))
}

pub open spec fn shielded_status_present_ids(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Set<PresentId> {
    group_present_ids(s, group_id).filter(|p_id: PresentId| is_recipient(s, s.presents[p_id], viewer))
}

pub open spec fn claimed_eligible_present_ids(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Set<PresentId> {
    eligible_status_present_ids(s, group_id, viewer)
        .filter(|p_id: PresentId| s.presents[p_id].claimed_by.is_some())
}

pub open spec fn unclaimed_eligible_present_ids(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Set<PresentId> {
    eligible_status_present_ids(s, group_id, viewer)
        .filter(|p_id: PresentId| s.presents[p_id].claimed_by.is_none())
}

pub open spec fn viewer_claimed_eligible_present_ids(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Set<PresentId> {
    eligible_status_present_ids(s, group_id, viewer)
        .filter(|p_id: PresentId| s.presents[p_id].claimed_by == Some(viewer))
}

pub open spec fn non_viewer_claimed_pool_count(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> nat {
    let eligible = eligible_status_present_ids(s, group_id, viewer).len();
    let viewer_claimed = viewer_claimed_eligible_present_ids(s, group_id, viewer).len();
    if eligible >= viewer_claimed {
        (eligible - viewer_claimed) as nat
    } else {
        0
    }
}

/// Structurally reads ONLY `s.groups[group_id].members`, `s.subgroups`, and `s.presents`
/// (NEVER reads `s.budgets`, NEVER reads `p.purchased`, NEVER reads `g.admin_reveal_own_claims`,
/// and NEVER distinguishes between distinct non-viewer buyers).
/// Mirrors `src/domain/rules.rs` exactly: suppresses aggregate counts whenever
/// `eligible < 3 || non_viewer_claimed_pool < 3` to prevent self-claim subtraction inference.
#[verifier::opaque]
pub open spec fn compute_group_status_overview(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
) -> Result<GroupStatusOverview, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(viewer) {
        Err(ProtocolError::NotGroupMember)
    } else {
        let total = group_present_ids(s, group_id).len();
        let eligible = eligible_status_present_ids(s, group_id, viewer).len();
        let shielded = shielded_status_present_ids(s, group_id, viewer).len();
        let claimed = claimed_eligible_present_ids(s, group_id, viewer).len();
        let unclaimed = unclaimed_eligible_present_ids(s, group_id, viewer).len();
        let non_viewer_pool = non_viewer_claimed_pool_count(s, group_id, viewer);
        if eligible == 0 {
            Ok(GroupStatusOverview {
                group_id,
                total_wishes: total,
                eligible_wish_count: 0,
                shielded_own_wish_count: shielded,
                visibility: CoordinationVisibility::NoEligibleWishes,
                claimed_wish_count: None,
                unclaimed_wish_count: None,
            })
        } else if eligible < MIN_COORDINATION_AGGREGATE_WISHES as nat
            || non_viewer_pool < MIN_COORDINATION_AGGREGATE_WISHES as nat
        {
            Ok(GroupStatusOverview {
                group_id,
                total_wishes: total,
                eligible_wish_count: eligible,
                shielded_own_wish_count: shielded,
                visibility: CoordinationVisibility::SuppressedSmallSample,
                claimed_wish_count: None,
                unclaimed_wish_count: None,
            })
        } else {
            Ok(GroupStatusOverview {
                group_id,
                total_wishes: total,
                eligible_wish_count: eligible,
                shielded_own_wish_count: shielded,
                visibility: CoordinationVisibility::Aggregated,
                claimed_wish_count: Some(claimed),
                unclaimed_wish_count: Some(unclaimed),
            })
        }
    }
}

proof fn lemma_finite_set_partition_len<A>(u: Set<A>, pred: spec_fn(A) -> bool)
    ensures
        u.filter(pred).len() + u.filter(|x: A| !pred(x)).len() == u.len(),
{
    let a = u.filter(pred);
    let b = u.filter(|x: A| !pred(x));
    assert(a.subset_of(u));
    assert(b.subset_of(u));
    vstd::set_lib::lemma_len_subset(a, u);
    vstd::set_lib::lemma_len_subset(b, u);
    assert(a.disjoint(b)) by {
        assert forall|x: A| !(a.contains(x) && b.contains(x)) by {}
    };
    assert(a.union(b) =~= u) by {
        assert forall|x: A| a.union(b).contains(x) <==> u.contains(x) by {}
    };
    vstd::set_lib::lemma_set_disjoint_lens(a, b);
}

/// Theorem 38 (Group Status Unconditional Surprise-Shield, Zero Bought-Gift Disclosure,
/// Non-Viewer Buyer-Identity Anonymity, Small-N & Self-Claim Subtraction Suppression, Conservation):
/// 1. Membership & existence checks are enforced (`GroupNotFound` / `NotGroupMember`).
/// 2. Unconditional Surprise Shield Non-Interference: mutating claim/purchase status on ANY
///    present `p_id` for which `viewer` is a recipient (personal OR subgroup wish, EVEN when
///    `can_reveal_own_claims` is true!) leaves `compute_group_status_overview` 100% identical.
/// 3. Zero Bought-Gift Disclosure: toggling `purchased` on ANY present `q_id` (even a
///    non-recipient wish!) leaves `compute_group_status_overview` 100% identical.
/// 4. Non-Viewer Buyer-Identity Anonymity: swapping `claimed_by` between any two non-viewer
///    buyers `buyer1 != viewer && buyer2 != viewer` on any present `q_id` leaves
///    `compute_group_status_overview` 100% identical.
/// 5. Small-N & Self-Claim Subtraction Privacy Guard + Partition Conservation:
///    `eligible + shielded == total_wishes`,
///    `(eligible < 3 || non_viewer_claimed_pool < 3) ==> claimed.is_none() && unclaimed.is_none()`,
///    and `Aggregated ==> eligible >= 3 && non_viewer_claimed_pool >= 3 && claimed + unclaimed == eligible`.
pub proof fn lemma_group_status_surprise_shield_and_small_n_guard(
    s1: SystemState,
    s2: SystemState,
    group_id: GroupId,
    viewer: UserId,
    p_id: PresentId,
    q_id: PresentId,
    new_purchased: bool,
    buyer1: UserId,
    buyer2: UserId,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
        is_recipient(s1, s1.presents[p_id], viewer),
    ensures
        !s1.groups.contains_key(group_id)
            ==> compute_group_status_overview(s1, group_id, viewer) == Err(ProtocolError::GroupNotFound),
        (s1.groups.contains_key(group_id) && !s1.groups[group_id].members.contains(viewer))
            ==> compute_group_status_overview(s1, group_id, viewer) == Err(ProtocolError::NotGroupMember),
        // Unconditional Surprise Shield non-interference
        compute_group_status_overview(s1, group_id, viewer)
            == compute_group_status_overview(s2, group_id, viewer),
        // Zero bought-gift disclosure (toggling `purchased` on ANY present q_id)
        s1.presents.contains_key(q_id) ==> (
            compute_group_status_overview(
                SystemState {
                    presents: s1.presents.insert(
                        q_id,
                        Present { purchased: new_purchased, ..s1.presents[q_id] },
                    ),
                    ..s1
                },
                group_id,
                viewer,
            ) == compute_group_status_overview(s1, group_id, viewer)
        ),
        // Non-viewer buyer-identity anonymity (swapping buyer1 -> buyer2 where neither is viewer)
        (s1.presents.contains_key(q_id)
            && s1.presents[q_id].claimed_by == Some(buyer1)
            && buyer1 != viewer
            && buyer2 != viewer) ==> (
            compute_group_status_overview(
                SystemState {
                    presents: s1.presents.insert(
                        q_id,
                        Present { claimed_by: Some(buyer2), ..s1.presents[q_id] },
                    ),
                    ..s1
                },
                group_id,
                viewer,
            ) == compute_group_status_overview(s1, group_id, viewer)
        ),
        // Small-N & self-claim subtraction guard + exact conservation
        match compute_group_status_overview(s1, group_id, viewer) {
            Ok(ov) => {
                &&& ov.eligible_wish_count + ov.shielded_own_wish_count == ov.total_wishes
                &&& (ov.eligible_wish_count == 0
                    ==> ov.visibility == CoordinationVisibility::NoEligibleWishes
                        && ov.claimed_wish_count.is_none()
                        && ov.unclaimed_wish_count.is_none())
                &&& (0 < ov.eligible_wish_count
                    && (ov.eligible_wish_count < MIN_COORDINATION_AGGREGATE_WISHES as nat
                        || non_viewer_claimed_pool_count(s1, group_id, viewer)
                            < MIN_COORDINATION_AGGREGATE_WISHES as nat)
                    ==> ov.visibility == CoordinationVisibility::SuppressedSmallSample
                        && ov.claimed_wish_count.is_none()
                        && ov.unclaimed_wish_count.is_none())
                &&& (ov.visibility == CoordinationVisibility::Aggregated
                    ==> ov.eligible_wish_count >= MIN_COORDINATION_AGGREGATE_WISHES as nat
                        && non_viewer_claimed_pool_count(s1, group_id, viewer)
                            >= MIN_COORDINATION_AGGREGATE_WISHES as nat
                        && ov.claimed_wish_count.is_some()
                        && ov.unclaimed_wish_count.is_some()
                        && ov.claimed_wish_count.unwrap() + ov.unclaimed_wish_count.unwrap()
                            == ov.eligible_wish_count)
            },
            Err(_) => true,
        },
{
    reveal(compute_group_status_overview);
    // 1. Surprise Shield non-interference between s1 and s2
    assert(group_present_ids(s1, group_id) =~= group_present_ids(s2, group_id));
    assert(eligible_status_present_ids(s1, group_id, viewer)
        =~= eligible_status_present_ids(s2, group_id, viewer)) by {
        assert forall|id: PresentId|
            eligible_status_present_ids(s1, group_id, viewer).contains(id)
                <==> eligible_status_present_ids(s2, group_id, viewer).contains(id) by {
            if id == p_id {
                assert(s1.presents[p_id].target == s2.presents[p_id].target);
                assert(is_recipient(s2, s2.presents[p_id], viewer));
            }
        }
    };
    assert(shielded_status_present_ids(s1, group_id, viewer)
        =~= shielded_status_present_ids(s2, group_id, viewer)) by {
        assert forall|id: PresentId|
            shielded_status_present_ids(s1, group_id, viewer).contains(id)
                <==> shielded_status_present_ids(s2, group_id, viewer).contains(id) by {
            if id == p_id {
                assert(s1.presents[p_id].target == s2.presents[p_id].target);
                assert(is_recipient(s2, s2.presents[p_id], viewer));
            }
        }
    };
    assert(claimed_eligible_present_ids(s1, group_id, viewer)
        =~= claimed_eligible_present_ids(s2, group_id, viewer)) by {
        assert forall|id: PresentId|
            claimed_eligible_present_ids(s1, group_id, viewer).contains(id)
                <==> claimed_eligible_present_ids(s2, group_id, viewer).contains(id) by {
            if id == p_id {
                assert(is_recipient(s1, s1.presents[p_id], viewer));
                assert(is_recipient(s2, s2.presents[p_id], viewer));
            }
        }
    };
    assert(unclaimed_eligible_present_ids(s1, group_id, viewer)
        =~= unclaimed_eligible_present_ids(s2, group_id, viewer)) by {
        assert forall|id: PresentId|
            unclaimed_eligible_present_ids(s1, group_id, viewer).contains(id)
                <==> unclaimed_eligible_present_ids(s2, group_id, viewer).contains(id) by {
            if id == p_id {
                assert(is_recipient(s1, s1.presents[p_id], viewer));
                assert(is_recipient(s2, s2.presents[p_id], viewer));
            }
        }
    };
    assert(viewer_claimed_eligible_present_ids(s1, group_id, viewer)
        =~= viewer_claimed_eligible_present_ids(s2, group_id, viewer)) by {
        assert forall|id: PresentId|
            viewer_claimed_eligible_present_ids(s1, group_id, viewer).contains(id)
                <==> viewer_claimed_eligible_present_ids(s2, group_id, viewer).contains(id) by {
            if id == p_id {
                assert(is_recipient(s1, s1.presents[p_id], viewer));
                assert(is_recipient(s2, s2.presents[p_id], viewer));
            }
        }
    };

    // 2. Zero bought-gift disclosure & non-viewer buyer-identity anonymity
    if s1.presents.contains_key(q_id) {
        let s_purch = SystemState {
            presents: s1.presents.insert(
                q_id,
                Present { purchased: new_purchased, ..s1.presents[q_id] },
            ),
            ..s1
        };
        assert(group_present_ids(s_purch, group_id) =~= group_present_ids(s1, group_id));
        assert(eligible_status_present_ids(s_purch, group_id, viewer)
            =~= eligible_status_present_ids(s1, group_id, viewer));
        assert(shielded_status_present_ids(s_purch, group_id, viewer)
            =~= shielded_status_present_ids(s1, group_id, viewer));
        assert(claimed_eligible_present_ids(s_purch, group_id, viewer)
            =~= claimed_eligible_present_ids(s1, group_id, viewer));
        assert(unclaimed_eligible_present_ids(s_purch, group_id, viewer)
            =~= unclaimed_eligible_present_ids(s1, group_id, viewer));
        assert(viewer_claimed_eligible_present_ids(s_purch, group_id, viewer)
            =~= viewer_claimed_eligible_present_ids(s1, group_id, viewer));

        if s1.presents[q_id].claimed_by == Some(buyer1) && buyer1 != viewer && buyer2 != viewer {
            let s_swap = SystemState {
                presents: s1.presents.insert(
                    q_id,
                    Present { claimed_by: Some(buyer2), ..s1.presents[q_id] },
                ),
                ..s1
            };
            assert(group_present_ids(s_swap, group_id) =~= group_present_ids(s1, group_id));
            assert(eligible_status_present_ids(s_swap, group_id, viewer)
                =~= eligible_status_present_ids(s1, group_id, viewer));
            assert(shielded_status_present_ids(s_swap, group_id, viewer)
                =~= shielded_status_present_ids(s1, group_id, viewer));
            assert(claimed_eligible_present_ids(s_swap, group_id, viewer)
                =~= claimed_eligible_present_ids(s1, group_id, viewer));
            assert(unclaimed_eligible_present_ids(s_swap, group_id, viewer)
                =~= unclaimed_eligible_present_ids(s1, group_id, viewer));
            assert(viewer_claimed_eligible_present_ids(s_swap, group_id, viewer)
                =~= viewer_claimed_eligible_present_ids(s1, group_id, viewer)) by {
                assert forall|id: PresentId|
                    viewer_claimed_eligible_present_ids(s_swap, group_id, viewer).contains(id)
                        <==> viewer_claimed_eligible_present_ids(s1, group_id, viewer).contains(id) by {
                    if id == q_id {
                        assert(s1.presents[q_id].claimed_by != Some(viewer));
                        assert(s_swap.presents[q_id].claimed_by != Some(viewer));
                    }
                }
            };
        }
    }

    // 3. Exact finite partition conservation
    let gp = group_present_ids(s1, group_id);
    let rec_pred = |id: PresentId| is_recipient(s1, s1.presents[id], viewer);
    lemma_finite_set_partition_len(gp, rec_pred);
    assert(shielded_status_present_ids(s1, group_id, viewer) =~= gp.filter(rec_pred));
    assert(eligible_status_present_ids(s1, group_id, viewer) =~= gp.filter(|id: PresentId| !rec_pred(id)));
    let el = eligible_status_present_ids(s1, group_id, viewer);
    let claim_pred = |id: PresentId| s1.presents[id].claimed_by.is_some();
    lemma_finite_set_partition_len(el, claim_pred);
    assert(claimed_eligible_present_ids(s1, group_id, viewer) =~= el.filter(claim_pred));
    assert(unclaimed_eligible_present_ids(s1, group_id, viewer)
        =~= el.filter(|id: PresentId| !claim_pred(id)));
}

/// Theorem 39 (Group Status Structural Budget & Admin-Reveal Isolation):
/// Mutating ANY user's private `BudgetPlan` or toggling `admin_reveal_own_claims` on ANY group
/// leaves `compute_group_status_overview(s, group_id, viewer)` 100% invariant.
pub proof fn lemma_group_status_budget_and_reveal_isolation(
    s: SystemState,
    group_id: GroupId,
    viewer: UserId,
    budget_key: (GroupId, UserId),
    budget_plan: BudgetPlan,
    reveal_set: Set<UserId>,
)
    requires
        wf(s),
    ensures
        compute_group_status_overview(
            SystemState { budgets: s.budgets.insert(budget_key, budget_plan), ..s },
            group_id,
            viewer,
        ) == compute_group_status_overview(s, group_id, viewer),
        s.groups.contains_key(group_id) ==> compute_group_status_overview(
            SystemState {
                groups: s.groups.insert(
                    group_id,
                    Group { admin_reveal_own_claims: reveal_set, ..s.groups[group_id] },
                ),
                ..s
            },
            group_id,
            viewer,
        ) == compute_group_status_overview(s, group_id, viewer),
{
    reveal(compute_group_status_overview);
    let s_bud = SystemState { budgets: s.budgets.insert(budget_key, budget_plan), ..s };
    assert(group_present_ids(s_bud, group_id) =~= group_present_ids(s, group_id));
    assert(eligible_status_present_ids(s_bud, group_id, viewer)
        =~= eligible_status_present_ids(s, group_id, viewer));
    assert(shielded_status_present_ids(s_bud, group_id, viewer)
        =~= shielded_status_present_ids(s, group_id, viewer));
    assert(claimed_eligible_present_ids(s_bud, group_id, viewer)
        =~= claimed_eligible_present_ids(s, group_id, viewer));
    assert(unclaimed_eligible_present_ids(s_bud, group_id, viewer)
        =~= unclaimed_eligible_present_ids(s, group_id, viewer));
    assert(viewer_claimed_eligible_present_ids(s_bud, group_id, viewer)
        =~= viewer_claimed_eligible_present_ids(s, group_id, viewer));

    if s.groups.contains_key(group_id) {
        let s_rev = SystemState {
            groups: s.groups.insert(
                group_id,
                Group { admin_reveal_own_claims: reveal_set, ..s.groups[group_id] },
            ),
            ..s
        };
        assert(group_present_ids(s_rev, group_id) =~= group_present_ids(s, group_id));
        assert(eligible_status_present_ids(s_rev, group_id, viewer)
            =~= eligible_status_present_ids(s, group_id, viewer));
        assert(shielded_status_present_ids(s_rev, group_id, viewer)
            =~= shielded_status_present_ids(s, group_id, viewer));
        assert(claimed_eligible_present_ids(s_rev, group_id, viewer)
            =~= claimed_eligible_present_ids(s, group_id, viewer));
        assert(unclaimed_eligible_present_ids(s_rev, group_id, viewer)
            =~= unclaimed_eligible_present_ids(s, group_id, viewer));
        assert(viewer_claimed_eligible_present_ids(s_rev, group_id, viewer)
            =~= viewer_claimed_eligible_present_ids(s, group_id, viewer));
    }
}

} // mod group_status_proofs

// ============================================================================
// SECTION 11: FORMAL i18n, CACHE COHERENCE, PLACEHOLDER & RTL/XSS PROOFS (THMS 40-43)
// ============================================================================

pub mod i18n_proofs {
    use vstd::prelude::*;
    use vstd::multiset::Multiset;

    pub type KeyId = u64;
    pub type PlaceholderId = u64;
    pub type AssetVersion = u64;

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum Locale {
        En,
        Es,
        Ca,
        Fr,
        De,
        Ar,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum TextDirection {
        Ltr,
        Rtl,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum CachePolicy {
        HeuristicStale,
        NoCacheRevalidate,
        NoStore,
    }

    pub ghost struct TranslationEntry {
        pub non_empty: bool,
        pub is_raw_key_token: bool,
        pub placeholders: Multiset<PlaceholderId>,
        pub contains_raw_html: bool,
    }

    pub ghost struct I18nCatalog {
        pub version: AssetVersion,
        pub required_dom_keys: Set<KeyId>,
        pub required_js_keys: Set<KeyId>,
        pub dicts: Map<Locale, Map<KeyId, TranslationEntry>>,
    }

    pub ghost enum ResolvedTranslation {
        Localized(Locale, TranslationEntry),
        FallbackEn(TranslationEntry),
        RawKeyLeak(KeyId),
    }

    pub open spec fn all_locales() -> Set<Locale> {
        Set::empty()
            .insert(Locale::En)
            .insert(Locale::Es)
            .insert(Locale::Ca)
            .insert(Locale::Fr)
            .insert(Locale::De)
            .insert(Locale::Ar)
    }

    pub open spec fn required_keys(c: I18nCatalog) -> Set<KeyId> {
        c.required_dom_keys.union(c.required_js_keys)
    }

    pub open spec fn locale_dir(l: Locale) -> TextDirection {
        match l {
            Locale::Ar => TextDirection::Rtl,
            _ => TextDirection::Ltr,
        }
    }

    pub open spec fn is_rtl(l: Locale) -> bool {
        locale_dir(l) == TextDirection::Rtl
    }

    pub open spec fn normalize_locale_spec(raw: Option<Locale>) -> Locale {
        match raw {
            Some(l) => l,
            None => Locale::En,
        }
    }

    /// Models `Cache-Control: no-cache` revalidation: when static assets enforce revalidation,
    /// the loaded locale bundle version always equals the served HTML document version.
    pub open spec fn asset_version_coherent(
        policy: CachePolicy,
        html_ver: AssetVersion,
        locale_ver: AssetVersion,
    ) -> bool {
        match policy {
            CachePolicy::NoCacheRevalidate | CachePolicy::NoStore => locale_ver == html_ver,
            CachePolicy::HeuristicStale => true,
        }
    }

    /// Mirrors `static/js/i18n/index.js::t(key, params)` exact fallback chain.
    pub open spec fn resolve_t(c: I18nCatalog, l: Locale, k: KeyId) -> ResolvedTranslation {
        if c.dicts.contains_key(l) && c.dicts[l].contains_key(k) {
            ResolvedTranslation::Localized(l, c.dicts[l][k])
        } else if c.dicts.contains_key(Locale::En) && c.dicts[Locale::En].contains_key(k) {
            ResolvedTranslation::FallbackEn(c.dicts[Locale::En][k])
        } else {
            ResolvedTranslation::RawKeyLeak(k)
        }
    }

    /// Mirrors `static/js/i18n/index.js::tp(baseKey, count)` 4-step CLDR fallback chain.
    pub open spec fn resolve_tp(
        c: I18nCatalog,
        l: Locale,
        cat_key: KeyId,
        other_key: KeyId,
    ) -> ResolvedTranslation {
        if c.dicts.contains_key(l) && c.dicts[l].contains_key(cat_key) {
            ResolvedTranslation::Localized(l, c.dicts[l][cat_key])
        } else if c.dicts.contains_key(l) && c.dicts[l].contains_key(other_key) {
            ResolvedTranslation::Localized(l, c.dicts[l][other_key])
        } else if c.dicts.contains_key(Locale::En) && c.dicts[Locale::En].contains_key(cat_key) {
            ResolvedTranslation::FallbackEn(c.dicts[Locale::En][cat_key])
        } else if c.dicts.contains_key(Locale::En) && c.dicts[Locale::En].contains_key(other_key) {
            ResolvedTranslation::FallbackEn(c.dicts[Locale::En][other_key])
        } else {
            ResolvedTranslation::RawKeyLeak(other_key)
        }
    }

    /// Global well-formedness of a 6-locale i18n catalog (enforced on real files by Tier A prover).
    pub open spec fn wf_i18n_catalog(c: I18nCatalog) -> bool {
        &&& (forall|l: Locale| #[trigger] c.dicts.contains_key(l))
        &&& required_keys(c).subset_of(c.dicts[Locale::En].dom())
        &&& (forall|l: Locale| #[trigger] c.dicts[l].dom() =~= c.dicts[Locale::En].dom())
        &&& (forall|l: Locale, k: KeyId|
            #[trigger] c.dicts[l].contains_key(k) ==> {
                let e = c.dicts[l][k];
                &&& e.non_empty
                &&& !e.is_raw_key_token
                &&& !e.contains_raw_html
                &&& e.placeholders =~= c.dicts[Locale::En][k].placeholders
            })
    }

    /// Theorem 40 (Total Coverage & 6-Locale Key Parity):
    /// Every DOM `data-i18n*` key and JS `t(...)` key exists in ALL 6 locales (`en`, `es`, `ca`,
    /// `fr`, `de`, `ar`) with non-empty localized text, and all 6 locale key domains are identical.
    pub proof fn lemma_i18n_total_coverage_and_parity(
        c: I18nCatalog,
        l1: Locale,
        l2: Locale,
        k: KeyId,
    )
        requires
            wf_i18n_catalog(c),
        ensures
            all_locales().contains(l1),
            c.dicts[l1].dom() == c.dicts[l2].dom(),
            required_keys(c).contains(k) ==> (
                c.dicts[l1].contains_key(k)
                    && c.dicts[l1][k].non_empty
                    && !c.dicts[l1][k].is_raw_key_token
            ),
    {
        assert(c.dicts[l1].dom() =~= c.dicts[Locale::En].dom());
        assert(c.dicts[l2].dom() =~= c.dicts[Locale::En].dom());
        assert(c.dicts[l1].dom() =~= c.dicts[l2].dom());
        if required_keys(c).contains(k) {
            assert(c.dicts[Locale::En].contains_key(k));
            assert(c.dicts[l1].contains_key(k));
        }
    }

    /// Theorem 41 (Zero Raw-Key Leakage & Cache-Coherent Version Lock):
    /// Under a well-formed catalog and `NoCacheRevalidate` static serving (preventing the
    /// split-version cache skew that exposed `tabs.status.label`), every required key in `t()`
    /// and every pluralized key in `tp()` resolves directly to `Localized(l, e)` — never
    /// `RawKeyLeak` and never an unintended English fallback.
    pub proof fn lemma_i18n_zero_raw_key_leakage_and_cache_coherence(
        c_html: I18nCatalog,
        c_loaded: I18nCatalog,
        policy: CachePolicy,
        l: Locale,
        k: KeyId,
        cat_key: KeyId,
        other_key: KeyId,
    )
        requires
            wf_i18n_catalog(c_html),
            policy == CachePolicy::NoCacheRevalidate,
            asset_version_coherent(policy, c_html.version, c_loaded.version),
            c_loaded.version == c_html.version ==> c_loaded == c_html,
            required_keys(c_html).contains(k),
            required_keys(c_html).contains(other_key),
        ensures
            match resolve_t(c_loaded, l, k) {
                ResolvedTranslation::Localized(rl, e) => rl == l && e.non_empty && !e.is_raw_key_token,
                _ => false,
            },
            match resolve_tp(c_loaded, l, cat_key, other_key) {
                ResolvedTranslation::Localized(rl, e) => rl == l && e.non_empty && !e.is_raw_key_token,
                _ => false,
            },
    {
        assert(c_loaded == c_html);
        lemma_i18n_total_coverage_and_parity(c_html, l, Locale::En, k);
        lemma_i18n_total_coverage_and_parity(c_html, l, Locale::En, other_key);
    }

    /// Theorem 42 (Placeholder Multiset Preservation & Complete Substitution):
    /// Every key `k` has the exact same placeholder multiset (names AND multiplicities) across
    /// all 6 locales, so any parameter set covering `en[k]` leaves zero unresolved placeholders
    /// in every locale `l`.
    pub proof fn lemma_i18n_placeholder_preservation(
        c: I18nCatalog,
        l1: Locale,
        l2: Locale,
        k: KeyId,
        provided_params: Set<PlaceholderId>,
    )
        requires
            wf_i18n_catalog(c),
            c.dicts[Locale::En].contains_key(k),
        ensures
            c.dicts[l1][k].placeholders == c.dicts[l2][k].placeholders,
            (forall|p: PlaceholderId|
                c.dicts[Locale::En][k].placeholders.count(p) > 0 ==> provided_params.contains(p))
            ==> (forall|p: PlaceholderId|
                c.dicts[l1][k].placeholders.count(p) > 0 ==> provided_params.contains(p)),
    {
        assert(c.dicts[l1].contains_key(k));
        assert(c.dicts[l2].contains_key(k));
        assert(c.dicts[l1][k].placeholders =~= c.dicts[Locale::En][k].placeholders);
        assert(c.dicts[l2][k].placeholders =~= c.dicts[Locale::En][k].placeholders);
        assert(c.dicts[l1][k].placeholders =~= c.dicts[l2][k].placeholders);
    }

    /// Theorem 43 (RTL Directionality, Fallback Idempotency & Text-Only XSS Soundness):
    /// 1. `is_rtl(l) <==> l == Locale::Ar`.
    /// 2. `normalize_locale_spec` is total, idempotent, and defaults unknown tags to `Locale::En`.
    /// 3. Every localized entry is free of raw HTML tags, preserving XSS-safe `textContent` sinks.
    pub proof fn lemma_i18n_rtl_fallback_and_xss_soundness(
        c: I18nCatalog,
        l: Locale,
        raw: Option<Locale>,
        k: KeyId,
    )
        requires
            wf_i18n_catalog(c),
            required_keys(c).contains(k),
        ensures
            is_rtl(l) <==> (l == Locale::Ar),
            (locale_dir(l) == TextDirection::Ltr) <==> (l != Locale::Ar),
            all_locales().contains(normalize_locale_spec(raw)),
            normalize_locale_spec(Some(normalize_locale_spec(raw))) == normalize_locale_spec(raw),
            !c.dicts[l][k].contains_raw_html,
    {
        lemma_i18n_total_coverage_and_parity(c, l, Locale::En, k);
    }

    // Verified executable refinements
    pub fn exec_locale_dir(l: Locale) -> (res: TextDirection)
        ensures
            res == locale_dir(l),
    {
        match l {
            Locale::Ar => TextDirection::Rtl,
            _ => TextDirection::Ltr,
        }
    }

    pub fn exec_is_rtl(l: Locale) -> (res: bool)
        ensures
            res == is_rtl(l),
    {
        match exec_locale_dir(l) {
            TextDirection::Rtl => true,
            TextDirection::Ltr => false,
        }
    }

    pub fn exec_normalize_locale(raw: Option<Locale>) -> (res: Locale)
        ensures
            res == normalize_locale_spec(raw),
    {
        match raw {
            Some(l) => l,
            None => Locale::En,
        }
    }

    pub fn scenario_i18n_invariants() {
        let ar_rtl = exec_is_rtl(Locale::Ar);
        let en_rtl = exec_is_rtl(Locale::En);
        let es_rtl = exec_is_rtl(Locale::Es);
        let ca_rtl = exec_is_rtl(Locale::Ca);
        let fr_rtl = exec_is_rtl(Locale::Fr);
        let de_rtl = exec_is_rtl(Locale::De);
        let fallback_loc = exec_normalize_locale(None);
        let ca_loc = exec_normalize_locale(Some(Locale::Ca));
        assert(ar_rtl);
        assert(!en_rtl && !es_rtl && !ca_rtl && !fr_rtl && !de_rtl);
        assert(fallback_loc == Locale::En);
        assert(ca_loc == Locale::Ca);
    }
}

// ============================================================================
// SECTION 12: FORMAL VISUAL DESIGN, RESPONSIVE LAYOUT, RTL & WCAG PROOFS (THMS 44-48)
// ============================================================================

pub mod visual_layout_proofs {
    use vstd::prelude::*;

    pub const DESKTOP_SINGLE_ROW_MIN_W: u64 = 1024;
    pub const DESKTOP_HEADER_1200_W: u64 = 1200;
    pub const MOBILE_VIEWPORT_W: u64 = 390;
    pub const MOBILE_TABS_BAR_MAX_H: u64 = 140;
    pub const FITTS_MIN_TARGET_PX: u64 = 44;
    pub const WCAG_SC_258_AA_TARGET_PX: u64 = 24;

    // Fixed-point WCAG 2.2 constants: luminance scaled by 10_000 (0.05 -> 500), ratio scaled by 100
    pub const LUM_SCALE: u64 = 10_000;
    pub const WCAG_LUM_OFFSET: u64 = 500;
    pub const WCAG_AA_LARGE_X100: u64 = 300;   // 3.00:1
    pub const WCAG_AA_NORMAL_X100: u64 = 450;  // 4.50:1
    pub const WCAG_AAA_NORMAL_X100: u64 = 700; // 7.00:1
    pub const WCAG_MAX_RATIO_X100: u64 = 2100; // 21.00:1

    // Exact sRGB relative luminances (scaled by 10_000) matching static/css/tokens.css
    // Cross-checked against tokens.css by tests/formal_i18n_design_verification.rs
    pub const LUM_CANVAS: u64 = 9326;         // #FAF7F2
    pub const LUM_SURFACE: u64 = 10000;       // #FFFFFF
    pub const LUM_SURFACE_SUBTLE: u64 = 8517; // #F3EDE3
    pub const LUM_SURFACE_HOVER: u64 = 8056;  // #EFE7DA
    pub const LUM_INK: u64 = 113;             // #1E1B18
    pub const LUM_INK_SECONDARY: u64 = 726;   // #534B42
    pub const LUM_INK_MUTED: u64 = 1184;      // #695F55
    pub const LUM_ACCENT: u64 = 1417;         // #B8421B
    pub const LUM_ACCENT_HOVER: u64 = 966;    // #9C3513
    pub const LUM_ACCENT_SOFT: u64 = 8621;    // #FBECE6
    pub const LUM_SAGE: u64 = 969;            // #246342
    pub const LUM_SAGE_SOFT: u64 = 8837;      // #EAF4EE
    pub const LUM_AMBER: u64 = 922;           // #7C4A10
    pub const LUM_AMBER_SOFT: u64 = 9053;     // #FDF3E3
    pub const LUM_SHIELD: u64 = 568;          // #2C436E
    pub const LUM_SHIELD_SOFT: u64 = 8846;    // #EEF2F8
    pub const LUM_DANGER: u64 = 1111;         // #B32626
    pub const LUM_DANGER_SOFT: u64 = 8693;    // #FDECEC

    pub const LUM_HC_INK: u64 = 0;            // #000000
    pub const LUM_HC_INK_SECONDARY: u64 = 103;// #1A1A1A
    pub const LUM_HC_SURFACE: u64 = 10000;    // #FFFFFF
    pub const LUM_HC_SURFACE_SUBTLE: u64 = 8879; // #F2F2F2
    pub const LUM_HC_MUTED: u64 = 194;        // #262626
    pub const LUM_HC_ACCENT: u64 = 523;       // #7A2104
    pub const LUM_HC_ACCENT_SOFT: u64 = 8958; // #FFF0EB
    pub const LUM_HC_SAGE: u64 = 558;         // #0E4D2C
    pub const LUM_HC_SAGE_SOFT: u64 = 9047;   // #EBF7F0
    pub const LUM_HC_AMBER: u64 = 574;        // #693700
    pub const LUM_HC_AMBER_SOFT: u64 = 9439;  // #FFF8EB
    pub const LUM_HC_SHIELD: u64 = 333;       // #003366
    pub const LUM_HC_SHIELD_SOFT: u64 = 8973; // #EDF4FC
    pub const LUM_HC_DANGER: u64 = 595;       // #8C0F0F
    pub const LUM_HC_DANGER_SOFT: u64 = 8567; // #FDEAEA

    pub ghost struct Rect {
        pub x: int,
        pub y: int,
        pub w: nat,
        pub h: nat,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct ExecRect {
        pub x: i64,
        pub y: i64,
        pub w: u64,
        pub h: u64,
    }

    impl View for ExecRect {
        type V = Rect;
        open spec fn view(&self) -> Rect {
            Rect { x: self.x as int, y: self.y as int, w: self.w as nat, h: self.h as nat }
        }
    }

    pub open spec fn rect_right(r: Rect) -> int {
        r.x + (r.w as int)
    }

    pub open spec fn rect_bottom(r: Rect) -> int {
        r.y + (r.h as int)
    }

    pub open spec fn rect_contained_in(child: Rect, parent: Rect) -> bool {
        &&& child.x >= parent.x
        &&& child.y >= parent.y
        &&& rect_right(child) <= rect_right(parent)
        &&& rect_bottom(child) <= rect_bottom(parent)
    }

    pub open spec fn rects_disjoint(a: Rect, b: Rect) -> bool {
        rect_right(a) <= b.x
            || rect_right(b) <= a.x
            || rect_bottom(a) <= b.y
            || rect_bottom(b) <= a.y
    }

    /// Horizontal RTL reflection inside container `[cx, cx + cw]`.
    pub open spec fn mirror_rect_rtl(r: Rect, cx: int, cw: nat) -> Rect {
        Rect {
            x: cx + (cw as int) - (r.x - cx) - (r.w as int),
            y: r.y,
            w: r.w,
            h: r.h,
        }
    }

    pub open spec fn sum_nats(xs: Seq<nat>) -> nat
        decreases xs.len(),
    {
        if xs.len() == 0 {
            0
        } else {
            sum_nats(xs.drop_last()) + xs.last()
        }
    }

    pub open spec fn flex_row_required_width(slot_ws: Seq<nat>, gap: nat, pad_inline: nat) -> nat {
        if slot_ws.len() == 0 {
            2 * pad_inline
        } else {
            2 * pad_inline + sum_nats(slot_ws) + ((slot_ws.len() - 1) as nat) * gap
        }
    }

    pub open spec fn flex_row_x(
        cx: int,
        pad_inline: nat,
        gap: nat,
        slot_ws: Seq<nat>,
        idx: int,
    ) -> int
        decreases idx,
    {
        if idx <= 0 {
            cx + (pad_inline as int)
        } else {
            flex_row_x(cx, pad_inline, gap, slot_ws, idx - 1)
                + (slot_ws[idx - 1] as int)
                + (gap as int)
        }
    }

    pub open spec fn flex_row_rect(
        cx: int,
        cy: int,
        pad_inline: nat,
        gap: nat,
        slot_ws: Seq<nat>,
        slot_hs: Seq<nat>,
        idx: int,
    ) -> Rect {
        Rect {
            x: flex_row_x(cx, pad_inline, gap, slot_ws, idx),
            y: cy,
            w: slot_ws[idx],
            h: slot_hs[idx],
        }
    }

    pub open spec fn wcag_contrast_meets(l1: nat, l2: nat, min_ratio_x100: nat) -> bool {
        let hi = if l1 >= l2 { l1 } else { l2 };
        let lo = if l1 >= l2 { l2 } else { l1 };
        (hi + WCAG_LUM_OFFSET as nat) * 100 >= (lo + WCAG_LUM_OFFSET as nat) * min_ratio_x100
    }

    pub open spec fn meets_fitts_target(r: Rect) -> bool {
        r.w >= FITTS_MIN_TARGET_PX as nat && r.h >= FITTS_MIN_TARGET_PX as nat
    }

    pub open spec fn aligned_4pt(px: nat) -> bool {
        px % 4 == 0
    }

    pub open spec fn aligned_8pt(px: nat) -> bool {
        px % 8 == 0
    }

    proof fn lemma_sum_nats_prefix_le(xs: Seq<nat>, k: int)
        requires
            0 <= k <= xs.len(),
        ensures
            sum_nats(xs.take(k)) <= sum_nats(xs),
        decreases xs.len() - k,
    {
        if k == xs.len() {
            assert(xs.take(k) =~= xs);
        } else {
            assert(xs.drop_last().take(k) =~= xs.take(k));
            lemma_sum_nats_prefix_le(xs.drop_last(), k);
        }
    }

    proof fn lemma_flex_row_x_closed_form(
        cx: int,
        pad_inline: nat,
        gap: nat,
        slot_ws: Seq<nat>,
        idx: int,
    )
        requires
            0 <= idx <= slot_ws.len(),
        ensures
            flex_row_x(cx, pad_inline, gap, slot_ws, idx)
                == cx + (pad_inline as int) + (sum_nats(slot_ws.take(idx)) as int)
                    + idx * (gap as int),
        decreases idx,
    {
        if idx == 0 {
            assert(slot_ws.take(0).len() == 0);
        } else {
            lemma_flex_row_x_closed_form(cx, pad_inline, gap, slot_ws, idx - 1);
            assert(slot_ws.take(idx).drop_last() =~= slot_ws.take(idx - 1));
            assert(slot_ws.take(idx).last() == slot_ws[idx - 1]);
            assert(idx * (gap as int) == (idx - 1) * (gap as int) + (gap as int)) by(nonlinear_arith);
        }
    }

    proof fn lemma_flex_row_pair_gap(
        cx: int,
        pad_inline: nat,
        gap: nat,
        slot_ws: Seq<nat>,
        i: int,
        j: int,
    )
        requires
            0 <= i < j,
            j < slot_ws.len(),
        ensures
            flex_row_x(cx, pad_inline, gap, slot_ws, i) + (slot_ws[i] as int) + (gap as int)
                <= flex_row_x(cx, pad_inline, gap, slot_ws, j),
        decreases j - i,
    {
        if j == i + 1 {
            // Direct from flex_row_x definition
        } else {
            lemma_flex_row_pair_gap(cx, pad_inline, gap, slot_ws, i, j - 1);
        }
    }

    /// Theorem 44 (Single-Row Desktop Header Width-Budget, Containment & Zero-Overflow):
    /// For any desktop viewport `W >= 1024`, container `C <= W`, and non-empty header slots
    /// whose total width + gaps + inline padding fits within `C`:
    /// - Every slot sits on 1 single row (`y == 0`) strictly contained inside `C` (zero overflow),
    /// - Every sibling pair `i < j` is pairwise disjoint with at least `gap` horizontal separation,
    /// - Total required width never exceeds `viewport_w`.
    pub proof fn lemma_desktop_header_single_row_invariants(
        viewport_w: nat,
        container_w: nat,
        container_h: nat,
        pad_inline: nat,
        gap: nat,
        slot_ws: Seq<nat>,
        slot_hs: Seq<nat>,
    )
        requires
            viewport_w >= DESKTOP_SINGLE_ROW_MIN_W as nat,
            container_w <= viewport_w,
            slot_ws.len() >= 1,
            slot_hs.len() == slot_ws.len(),
            forall|i: int| 0 <= i < slot_ws.len() ==> slot_ws[i] >= 1 && slot_hs[i] <= container_h,
            flex_row_required_width(slot_ws, gap, pad_inline) <= container_w,
        ensures
            forall|i: int| 0 <= i < slot_ws.len() ==>
                rect_contained_in(
                    flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i),
                    Rect { x: 0, y: 0, w: container_w, h: container_h },
                ),
            forall|i: int, j: int| 0 <= i < j && j < slot_ws.len() ==> (
                rect_right(#[trigger] flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i)) + (gap as int)
                    <= (#[trigger] flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j)).x
                && rects_disjoint(
                    flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i),
                    flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j),
                )
            ),
            flex_row_required_width(slot_ws, gap, pad_inline) <= viewport_w,
    {
        let parent = Rect { x: 0, y: 0, w: container_w, h: container_h };
        assert forall|i: int| 0 <= i < slot_ws.len() implies
            rect_contained_in(flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i), parent)
        by {
            lemma_flex_row_x_closed_form(0, pad_inline, gap, slot_ws, i);
            assert(slot_ws.take(i + 1).drop_last() =~= slot_ws.take(i));
            assert(slot_ws.take(i + 1).last() == slot_ws[i]);
            lemma_sum_nats_prefix_le(slot_ws, i + 1);
            assert(i <= slot_ws.len() - 1);
            assert(i * (gap as int) <= (slot_ws.len() - 1) * (gap as int)) by(nonlinear_arith)
                requires 0 <= i <= slot_ws.len() - 1;
        };

        assert forall|i: int, j: int| 0 <= i < j && j < slot_ws.len() implies (
            rect_right(#[trigger] flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i)) + (gap as int)
                <= (#[trigger] flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j)).x
            && rects_disjoint(
                flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i),
                flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j),
            )
        ) by {
            lemma_flex_row_pair_gap(0, pad_inline, gap, slot_ws, i, j);
            let ri = flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i);
            let rj = flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j);
            assert(rect_right(ri) + (gap as int) <= rj.x);
            assert(rect_right(ri) <= rj.x);
            assert(rects_disjoint(ri, rj));
        };
    }

    /// Theorem 45 (5-Tab Bar Desktop Single-Row & Mobile 390px Envelope + 2-Band Group Bar):
    /// 1. Desktop (`W >= 1024`): 5 equal columns in 1 single row (zero orphan tab), every tab
    ///    satisfies Fitts's Law (`w >= 44`, `h >= 44`) and fits strictly inside `.workspace-tabs`.
    /// 2. Mobile (`W == 390`): 6-track 2-row partition (Row 1: `3 + 3`, Row 2: `2 + 2 + 2`),
    ///    every tab satisfies `w >= 44` & `h >= 44`, and total bar height `<= 140px`.
    /// 3. 2-Band Active Group Bar: moving `[Edit Circle]` into Band 1 (`.group-bar__header`)
    ///    gives title + badges + action full container width (`>= 900px` at `W >= 1024`),
    ///    preventing orphan wrap under verbose Catalan/German/French labels.
    pub proof fn lemma_five_tab_bar_and_group_bar_envelope(
        desktop_w: nat,
        desktop_outer_pad: nat,
        desktop_bar_pad: nat,
        desktop_gap: nat,
        desktop_tab_h: nat,
        mobile_tab_h: nat,
        title_badges_w: nat,
        edit_btn_w: nat,
    )
        requires
            desktop_w >= DESKTOP_SINGLE_ROW_MIN_W as nat,
            desktop_outer_pad <= 24,
            desktop_bar_pad <= 12,
            desktop_gap <= 12,
            desktop_tab_h >= FITTS_MIN_TARGET_PX as nat,
            mobile_tab_h >= FITTS_MIN_TARGET_PX as nat,
            mobile_tab_h <= 56,
            title_badges_w <= 640,
            edit_btn_w <= 220,
        ensures
            ({
                let inner_w = (desktop_w - 2 * desktop_outer_pad - 2 * desktop_bar_pad) as nat;
                let tab_w = ((inner_w - 4 * desktop_gap) / 5) as nat;
                &&& tab_w >= FITTS_MIN_TARGET_PX as nat
                &&& 5 * tab_w + 4 * desktop_gap <= inner_w
            }),
            ({
                let m_inner_w: nat = (390 - 2 * 12 - 2 * 8) as nat;
                let row1_tab_w: nat = ((m_inner_w - 8) / 2) as nat;
                let row2_tab_w: nat = ((m_inner_w - 16) / 3) as nat;
                let bar_h: nat = 2 * mobile_tab_h + 8 + 2 * 8;
                &&& row1_tab_w >= FITTS_MIN_TARGET_PX as nat
                &&& row2_tab_w >= FITTS_MIN_TARGET_PX as nat
                &&& 2 * row1_tab_w + 8 <= m_inner_w
                &&& 3 * row2_tab_w + 16 <= m_inner_w
                &&& bar_h <= MOBILE_TABS_BAR_MAX_H as nat
            }),
            ({
                let group_bar_inner_w = (desktop_w - 2 * desktop_outer_pad - 2 * 24) as nat;
                title_badges_w + 16 + edit_btn_w <= group_bar_inner_w
            }),
    {
    }

    /// Theorem 46 (RTL Logical Mirroring Involution Preserves Containment, Fitts & Disjointness):
    /// Proves horizontal reflection `mirror_rect_rtl(r, cx, cw)` is an exact involution that
    /// preserves container containment, Fitts's Law dimensions, row alignment, and pairwise
    /// disjointness with exact gap symmetry (reversing left-to-right order into right-to-left).
    pub proof fn lemma_rtl_mirror_involution_preserves_layout_invariants(
        a: Rect,
        b: Rect,
        container: Rect,
        gap: nat,
    )
        requires
            rect_contained_in(a, container),
            rect_contained_in(b, container),
        ensures
            mirror_rect_rtl(mirror_rect_rtl(a, container.x, container.w), container.x, container.w) == a,
            rect_contained_in(mirror_rect_rtl(a, container.x, container.w), container),
            rect_contained_in(mirror_rect_rtl(b, container.x, container.w), container),
            meets_fitts_target(a) <==> meets_fitts_target(mirror_rect_rtl(a, container.x, container.w)),
            rects_disjoint(a, b) <==> rects_disjoint(
                mirror_rect_rtl(a, container.x, container.w),
                mirror_rect_rtl(b, container.x, container.w),
            ),
            (rect_right(a) + (gap as int) <= b.x) <==> (
                rect_right(mirror_rect_rtl(b, container.x, container.w)) + (gap as int)
                    <= mirror_rect_rtl(a, container.x, container.w).x
            ),
    {
    }

    /// Theorem 47 (WCAG 2.2 Fixed-Point Contrast Algebra & Design Token Palette Soundness):
    /// Proves contrast symmetry, threshold monotonicity (`AAA ==> AA_normal ==> AA_large`),
    /// luminance monotonicity, exact `21.00:1` extremum, AND verifies EVERY Standard Editorial
    /// (`>= 4.50:1` AA) and High-Contrast AAA (`>= 7.00:1` AAA) token pair from `tokens.css`.
    pub proof fn lemma_wcag_contrast_algebra_and_token_soundness(
        l1: nat,
        l2: nat,
        l1_hi: nat,
        l2_lo: nat,
        t1: nat,
        t2: nat,
    )
        requires
            l1 <= LUM_SCALE as nat,
            l2 <= LUM_SCALE as nat,
            l1_hi <= LUM_SCALE as nat,
            l2_lo <= LUM_SCALE as nat,
        ensures
            wcag_contrast_meets(l1, l2, t1) <==> wcag_contrast_meets(l2, l1, t1),
            (t1 >= t2 && wcag_contrast_meets(l1, l2, t1)) ==> wcag_contrast_meets(l1, l2, t2),
            (l1 >= l2 && l1_hi >= l1 && l2_lo <= l2 && wcag_contrast_meets(l1, l2, t1))
                ==> wcag_contrast_meets(l1_hi, l2_lo, t1),
            wcag_contrast_meets(0, LUM_SCALE as nat, WCAG_MAX_RATIO_X100 as nat),
            // Standard Editorial Palette (static/css/tokens.css) — all >= WCAG 2.2 AA (4.50:1)
            wcag_contrast_meets(LUM_INK as nat, LUM_CANVAS as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_INK_SECONDARY as nat, LUM_CANVAS as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_INK_MUTED as nat, LUM_CANVAS as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_INK_MUTED as nat, LUM_SURFACE_SUBTLE as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_ACCENT as nat, LUM_SURFACE as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_ACCENT as nat, LUM_ACCENT_SOFT as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_SAGE as nat, LUM_SURFACE as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_SAGE as nat, LUM_SAGE_SOFT as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_AMBER as nat, LUM_AMBER_SOFT as nat, WCAG_AA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_SHIELD as nat, LUM_SHIELD_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_DANGER as nat, LUM_DANGER_SOFT as nat, WCAG_AA_NORMAL_X100 as nat),
            // High-Contrast AAA Palette (static/css/tokens.css) — all >= WCAG 2.2 AAA (7.00:1)
            wcag_contrast_meets(LUM_HC_INK as nat, LUM_HC_SURFACE as nat, WCAG_MAX_RATIO_X100 as nat),
            wcag_contrast_meets(LUM_HC_MUTED as nat, LUM_HC_SURFACE as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_ACCENT as nat, LUM_HC_ACCENT_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_ACCENT as nat, LUM_HC_SURFACE as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_SAGE as nat, LUM_HC_SAGE_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_AMBER as nat, LUM_HC_AMBER_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_SHIELD as nat, LUM_HC_SHIELD_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
            wcag_contrast_meets(LUM_HC_DANGER as nat, LUM_HC_DANGER_SOFT as nat, WCAG_AAA_NORMAL_X100 as nat),
    {
        if t1 >= t2 && wcag_contrast_meets(l1, l2, t1) {
            let lo = if l1 >= l2 { l2 } else { l1 };
            assert((lo + WCAG_LUM_OFFSET as nat) * t1 >= (lo + WCAG_LUM_OFFSET as nat) * t2)
                by(nonlinear_arith)
                requires t1 >= t2;
        }
        if l1 >= l2 && l1_hi >= l1 && l2_lo <= l2 && wcag_contrast_meets(l1, l2, t1) {
            assert((l2_lo + WCAG_LUM_OFFSET as nat) * t1 <= (l2 + WCAG_LUM_OFFSET as nat) * t1)
                by(nonlinear_arith)
                requires l2_lo <= l2;
        }
    }

    /// Theorem 48 (Fitts's Law AAA Dominance & 4pt/8pt Spacing Grid Algebraic Closure):
    /// 1. Every `44x44px` Fitts target strictly dominates WCAG 2.2 SC 2.5.8 AA (`24x24px`).
    /// 2. Every `--space-1..--space-9` token (`4, 8, 12, 16, 24, 32, 48, 64, 80`) satisfies
    ///    `aligned_4pt`, `aligned_8pt(x) ==> aligned_4pt(x)`, and `aligned_4pt` is closed under
    ///    addition and non-negative integer scaling.
    pub proof fn lemma_fitts_and_spacing_grid_soundness(r: Rect, a: nat, b: nat, k: nat)
        ensures
            meets_fitts_target(r)
                ==> (r.w >= WCAG_SC_258_AA_TARGET_PX as nat && r.h >= WCAG_SC_258_AA_TARGET_PX as nat),
            aligned_8pt(a) ==> aligned_4pt(a),
            (aligned_4pt(a) && aligned_4pt(b)) ==> aligned_4pt(a + b),
            aligned_4pt(a) ==> aligned_4pt(a * k),
            aligned_4pt(4) && aligned_4pt(8) && aligned_4pt(12) && aligned_4pt(16)
                && aligned_4pt(24) && aligned_4pt(32) && aligned_4pt(48) && aligned_4pt(64) && aligned_4pt(80),
    {
        if aligned_4pt(a) {
            let q: nat = a / 4;
            assert(a == 4 * q);
            assert(a * k == 4 * (q * k)) by(nonlinear_arith)
                requires a == 4 * q;
            assert((4 * (q * k)) % 4 == 0);
        }
    }

    // Verified executable refinements
    pub fn exec_wcag_contrast_meets(l1: u64, l2: u64, min_ratio_x100: u64) -> (res: bool)
        requires
            l1 <= LUM_SCALE,
            l2 <= LUM_SCALE,
            min_ratio_x100 <= WCAG_MAX_RATIO_X100,
        ensures
            res == wcag_contrast_meets(l1 as nat, l2 as nat, min_ratio_x100 as nat),
    {
        let hi: u128 = if l1 >= l2 { l1 as u128 } else { l2 as u128 };
        let lo: u128 = if l1 >= l2 { l2 as u128 } else { l1 as u128 };
        let hi_adj: u128 = hi + WCAG_LUM_OFFSET as u128;
        let lo_adj: u128 = lo + WCAG_LUM_OFFSET as u128;
        let ratio_u128: u128 = min_ratio_x100 as u128;
        proof {
            assert(hi_adj <= 10_500u128 && lo_adj <= 10_500u128 && ratio_u128 <= 2100u128);
            assert((lo_adj as nat) * (ratio_u128 as nat) <= 10_500nat * 2100nat) by(nonlinear_arith)
                requires lo_adj <= 10_500u128 && ratio_u128 <= 2100u128;
        }
        hi_adj * 100u128 >= lo_adj * ratio_u128
    }

    pub fn exec_rect_contained_in(child: ExecRect, parent: ExecRect) -> (res: bool)
        requires
            child.x >= 0 && child.y >= 0 && parent.x >= 0 && parent.y >= 0,
            child.x <= 1_000_000 && child.y <= 1_000_000 && child.w <= 1_000_000 && child.h <= 1_000_000,
            parent.x <= 1_000_000 && parent.y <= 1_000_000 && parent.w <= 1_000_000 && parent.h <= 1_000_000,
        ensures
            res == rect_contained_in(child@, parent@),
    {
        child.x >= parent.x
            && child.y >= parent.y
            && (child.x as i128) + (child.w as i128) <= (parent.x as i128) + (parent.w as i128)
            && (child.y as i128) + (child.h as i128) <= (parent.y as i128) + (parent.h as i128)
    }

    pub fn exec_rects_disjoint(a: ExecRect, b: ExecRect) -> (res: bool)
        requires
            a.x >= 0 && a.y >= 0 && b.x >= 0 && b.y >= 0,
            a.x <= 1_000_000 && a.y <= 1_000_000 && a.w <= 1_000_000 && a.h <= 1_000_000,
            b.x <= 1_000_000 && b.y <= 1_000_000 && b.w <= 1_000_000 && b.h <= 1_000_000,
        ensures
            res == rects_disjoint(a@, b@),
    {
        (a.x as i128) + (a.w as i128) <= (b.x as i128)
            || (b.x as i128) + (b.w as i128) <= (a.x as i128)
            || (a.y as i128) + (a.h as i128) <= (b.y as i128)
            || (b.y as i128) + (b.h as i128) <= (a.y as i128)
    }

    pub fn exec_mirror_rect_rtl(r: ExecRect, cx: i64, cw: u64) -> (res: ExecRect)
        requires
            cx >= 0 && cx <= 1_000_000 && cw <= 1_000_000,
            r.x >= cx && r.y >= 0 && r.y <= 1_000_000 && r.w <= cw,
            (r.x as int) + (r.w as int) <= (cx as int) + (cw as int),
        ensures
            res@ == mirror_rect_rtl(r@, cx as int, cw as nat),
    {
        let offset: i64 = r.x - cx;
        let mirrored_x: i64 = cx + (cw as i64) - offset - (r.w as i64);
        ExecRect { x: mirrored_x, y: r.y, w: r.w, h: r.h }
    }

    pub fn scenario_visual_layout_and_a11y() {
        let ok_ink = exec_wcag_contrast_meets(LUM_INK, LUM_CANVAS, WCAG_AAA_NORMAL_X100);
        let ok_acc = exec_wcag_contrast_meets(LUM_ACCENT, LUM_ACCENT_SOFT, WCAG_AA_NORMAL_X100);
        let ok_hc_amb = exec_wcag_contrast_meets(LUM_HC_AMBER, LUM_HC_AMBER_SOFT, WCAG_AAA_NORMAL_X100);
        let ok_hc_ink = exec_wcag_contrast_meets(LUM_HC_INK, LUM_HC_SURFACE, WCAG_MAX_RATIO_X100);
        assert(ok_ink && ok_acc && ok_hc_amb && ok_hc_ink);

        // Verify RTL mirroring involution & containment on concrete 1280px header controls
        let container = ExecRect { x: 0, y: 0, w: 1232, h: 72 };
        let brand = ExecRect { x: 24, y: 14, w: 180, h: 44 };
        let logout = ExecRect { x: 1080, y: 14, w: 128, h: 44 };
        let brand_in = exec_rect_contained_in(brand, container);
        let logout_in = exec_rect_contained_in(logout, container);
        let ltr_disj = exec_rects_disjoint(brand, logout);
        assert(brand_in && logout_in && ltr_disj);

        let brand_rtl = exec_mirror_rect_rtl(brand, 0, 1232);
        let logout_rtl = exec_mirror_rect_rtl(logout, 0, 1232);
        let brand_rtl_in = exec_rect_contained_in(brand_rtl, container);
        let logout_rtl_in = exec_rect_contained_in(logout_rtl, container);
        let rtl_disj = exec_rects_disjoint(brand_rtl, logout_rtl);
        let brand_roundtrip = exec_mirror_rect_rtl(brand_rtl, 0, 1232);
        assert(brand_rtl_in && logout_rtl_in && rtl_disj);
        assert(brand_roundtrip == brand);

        proof {
            lemma_five_tab_bar_and_group_bar_envelope(1280, 24, 8, 8, 64, 52, 500, 160);
            lemma_five_tab_bar_and_group_bar_envelope(1024, 24, 8, 8, 64, 52, 500, 160);
            lemma_fitts_and_spacing_grid_soundness(brand@, 8, 16, 3);
        }
    }
}

// ============================================================================
// SECTION 13: IMAGE AVATAR UPLOADS, AUTHZ ISOLATION, ZERO-ORPHAN LIFECYCLE
//             AND METADATA-FREE VALIDATION (Theorems 49–51)
// ============================================================================
pub mod avatar_proofs {
    use super::*;

    /// Canonical avatar validation and storage quota constants (synced mechanically
    /// with `src/domain/avatar.rs` via `tests/formal_i18n_design_verification.rs`).
    pub const AVATAR_MAX_BYTES: u64 = 524_288; // 512 KiB
    pub const AVATAR_MAX_DIM: u64 = 2_048; // 2048 px
    pub const AVATAR_MAX_TOTAL: u64 = 2_000; // 2,000 files global cap
    pub const AVATAR_MAX_STORAGE_BYTES: u64 = 209_715_200; // 200 MiB global disk cap

    #[derive(PartialEq, Eq, Structural, Copy, Clone)]
    pub enum AvatarFormatKind {
        Png,
        Jpeg,
        Webp,
        Svg,
        Gif,
        Html,
        Unknown,
    }

    pub open spec fn is_allowed_avatar_format(fmt: AvatarFormatKind) -> bool {
        match fmt {
            AvatarFormatKind::Png | AvatarFormatKind::Jpeg | AvatarFormatKind::Webp => true,
            _ => false,
        }
    }

    #[derive(PartialEq, Eq, Structural, Copy, Clone)]
    pub struct AvatarImageCandidate {
        pub format: AvatarFormatKind,
        pub byte_len: nat,
        pub width: nat,
        pub height: nat,
        pub is_animated: bool,
        pub has_trailing_polyglot: bool,
        pub crc_valid: bool,
    }

    #[derive(PartialEq, Eq, Structural, Copy, Clone)]
    pub struct SanitizedAvatarArtifact {
        pub format: AvatarFormatKind,
        pub byte_len: nat,
        pub width: nat,
        pub height: nat,
        pub exif_present: bool,
        pub gps_present: bool,
        pub text_chunks: nat,
    }

    /// Pure domain admission predicate mirroring `src/domain/avatar.rs::validate_and_strip_avatar`.
    pub open spec fn avatar_candidate_accepted(c: AvatarImageCandidate) -> bool {
        is_allowed_avatar_format(c.format)
            && c.byte_len >= 1
            && c.byte_len <= AVATAR_MAX_BYTES as nat
            && c.width >= 1
            && c.width <= AVATAR_MAX_DIM as nat
            && c.height >= 1
            && c.height <= AVATAR_MAX_DIM as nat
            && !c.is_animated
            && !c.has_trailing_polyglot
            && c.crc_valid
    }

    /// Rebuilt artifact produced by strict allowlist chunk/segment reconstruction.
    pub open spec fn rebuild_sanitized_avatar(
        c: AvatarImageCandidate,
        rebuilt_len: nat,
    ) -> Option<SanitizedAvatarArtifact> {
        if avatar_candidate_accepted(c) && rebuilt_len >= 1 && rebuilt_len <= c.byte_len {
            Some(SanitizedAvatarArtifact {
                format: c.format,
                byte_len: rebuilt_len,
                width: c.width,
                height: c.height,
                exif_present: false,
                gps_present: false,
                text_chunks: 0,
            })
        } else {
            None
        }
    }

    /// Storage quota admission predicate mirroring `AvatarService::check_storage_quota`.
    pub open spec fn quota_allows_avatar_write(
        file_count: nat,
        total_bytes: nat,
        new_bytes: nat,
        is_replacement: bool,
    ) -> bool {
        let projected_count = if is_replacement { file_count } else { file_count + 1 };
        let projected_bytes = total_bytes + new_bytes;
        projected_count <= AVATAR_MAX_TOTAL as nat
            && projected_bytes <= AVATAR_MAX_STORAGE_BYTES as nat
    }

    /// Self-avatar upload authorization: ONLY the account owner may mutate their own avatar.
    pub open spec fn can_mutate_self_avatar(actor: UserId, target: UserId) -> bool {
        actor == target
    }

    /// Managed-person avatar upload authorization: actor must be a member of the person's
    /// group, and COPPA / GDPR Art. 8 requires parental consent attestation for minors.
    pub open spec fn can_mutate_managed_person_avatar(
        s: SystemState,
        actor: UserId,
        mp_id: ManagedPersonId,
    ) -> bool {
        s.managed_persons.contains_key(mp_id)
            && {
                let mp = s.managed_persons[mp_id];
                s.groups.contains_key(mp.group_id)
                    && s.groups[mp.group_id].members.contains(actor)
                    && (!mp.is_minor || mp.parental_consent_attested)
            }
    }

    /// Read authorization for a signed-in user's avatar: self OR shared-group co-member.
    pub open spec fn can_view_user_avatar(
        s: SystemState,
        viewer: UserId,
        owner: UserId,
    ) -> bool {
        viewer == owner
            || exists|g_id: GroupId|
                s.groups.contains_key(g_id)
                    && s.groups[g_id].members.contains(viewer)
                    && s.groups[g_id].members.contains(owner)
    }

    /// Read authorization for a managed person's avatar: viewer must be a member of that group.
    pub open spec fn can_view_managed_person_avatar(
        s: SystemState,
        viewer: UserId,
        mp_id: ManagedPersonId,
    ) -> bool {
        s.managed_persons.contains_key(mp_id)
            && {
                let mp = s.managed_persons[mp_id];
                s.groups.contains_key(mp.group_id)
                    && s.groups[mp.group_id].members.contains(viewer)
            }
    }

    /// Abstract avatar reference & file store model proving zero-orphan conservation.
    pub struct AvatarStoreState {
        pub user_avatars: Map<UserId, nat>,
        pub managed_avatars: Map<ManagedPersonId, nat>,
        pub stored_files: Set<nat>,
    }

    pub open spec fn referenced_avatar_ids(st: AvatarStoreState) -> Set<nat> {
        st.user_avatars.values().union(st.managed_avatars.values())
    }

    /// Strong injectivity + exact file-set conservation invariant:
    /// 1. Distinct users hold distinct avatar IDs; distinct managed persons hold distinct IDs;
    ///    user and managed-person avatar IDs are disjoint (guaranteed by fresh UUIDv4 minting).
    /// 2. The set of files on disk equals the exact set of referenced avatar IDs (0 orphans, 0 dangling).
    pub open spec fn avatar_store_well_formed(st: AvatarStoreState) -> bool {
        (forall|u1: UserId, u2: UserId|
            st.user_avatars.contains_key(u1) && st.user_avatars.contains_key(u2) && u1 != u2
                ==> st.user_avatars[u1] != st.user_avatars[u2])
            && (forall|m1: ManagedPersonId, m2: ManagedPersonId|
                st.managed_avatars.contains_key(m1)
                    && st.managed_avatars.contains_key(m2)
                    && m1 != m2
                    ==> st.managed_avatars[m1] != st.managed_avatars[m2])
            && st.user_avatars.values().disjoint(st.managed_avatars.values())
            && st.stored_files =~= referenced_avatar_ids(st)
    }

    /// Transition 1: Upload or replace a user's avatar with fresh ID `new_id`.
    pub open spec fn store_set_user_avatar(
        st: AvatarStoreState,
        user: UserId,
        new_id: nat,
    ) -> AvatarStoreState {
        let after_old_removed = if st.user_avatars.contains_key(user) {
            st.stored_files.remove(st.user_avatars[user])
        } else {
            st.stored_files
        };
        AvatarStoreState {
            user_avatars: st.user_avatars.insert(user, new_id),
            managed_avatars: st.managed_avatars,
            stored_files: after_old_removed.insert(new_id),
        }
    }

    /// Transition 2: Delete a user's custom avatar.
    pub open spec fn store_delete_user_avatar(
        st: AvatarStoreState,
        user: UserId,
    ) -> AvatarStoreState {
        let next_files = if st.user_avatars.contains_key(user) {
            st.stored_files.remove(st.user_avatars[user])
        } else {
            st.stored_files
        };
        AvatarStoreState {
            user_avatars: st.user_avatars.remove(user),
            managed_avatars: st.managed_avatars,
            stored_files: next_files,
        }
    }

    /// Transition 3: Upload or replace a managed person's avatar with fresh ID `new_id`.
    pub open spec fn store_set_managed_avatar(
        st: AvatarStoreState,
        mp: ManagedPersonId,
        new_id: nat,
    ) -> AvatarStoreState {
        let after_old_removed = if st.managed_avatars.contains_key(mp) {
            st.stored_files.remove(st.managed_avatars[mp])
        } else {
            st.stored_files
        };
        AvatarStoreState {
            user_avatars: st.user_avatars,
            managed_avatars: st.managed_avatars.insert(mp, new_id),
            stored_files: after_old_removed.insert(new_id),
        }
    }

    /// Transition 4: Delete a managed person (and its avatar if present).
    pub open spec fn store_delete_managed_person(
        st: AvatarStoreState,
        mp: ManagedPersonId,
    ) -> AvatarStoreState {
        let next_files = if st.managed_avatars.contains_key(mp) {
            st.stored_files.remove(st.managed_avatars[mp])
        } else {
            st.stored_files
        };
        AvatarStoreState {
            user_avatars: st.user_avatars,
            managed_avatars: st.managed_avatars.remove(mp),
            stored_files: next_files,
        }
    }

    /// Transition 5: Delete a group (batch-deleting all managed-person avatars in `group_mps`).
    pub open spec fn store_delete_group_avatars(
        st: AvatarStoreState,
        group_mps: Set<ManagedPersonId>,
    ) -> AvatarStoreState {
        let remaining_mps = st.managed_avatars.remove_keys(group_mps);
        let removed_ids = st.managed_avatars.restrict(group_mps).values();
        AvatarStoreState {
            user_avatars: st.user_avatars,
            managed_avatars: remaining_mps,
            stored_files: st.stored_files.difference(removed_ids),
        }
    }

    /// Transition 6: GDPR Art. 17 account erasure — removes the user's own avatar AND
    /// batch-deletes all managed-person avatars belonging to emptied groups.
    pub open spec fn store_gdpr_art17_erase_user(
        st: AvatarStoreState,
        user: UserId,
        emptied_group_mps: Set<ManagedPersonId>,
    ) -> AvatarStoreState {
        let after_groups = store_delete_group_avatars(st, emptied_group_mps);
        store_delete_user_avatar(after_groups, user)
    }

    /// Theorem 49 (Avatar Authorization, Cross-Group Isolation, COPPA Gate & Surprise Shield Non-Interference):
    /// 1. Only the user themselves can mutate their own avatar (`actor != target ==> !can_mutate_self_avatar`).
    /// 2. Managed-person avatar mutation requires group membership AND COPPA parental consent for minors.
    /// 3. An outsider who shares no group with `owner` (or is not in `mp`'s group) can NEVER view their avatar.
    /// 4. Avatar mutations do NOT touch `SystemState` (presents, claims, purchases, budgets), so
    ///    `project_present` and `project_my_wishlist_item` are strictly invariant (Surprise Shield Non-Interference),
    ///    and for any non-revealing recipient, `project_present` always redacts `claimed_by == None && !purchased`.
    pub proof fn theorem_49_avatar_authz_isolation_and_surprise_shield_non_interference(
        s: SystemState,
        actor: UserId,
        target: UserId,
        outsider: UserId,
        mp_id: ManagedPersonId,
        p_id: PresentId,
    )
        requires
            actor != target,
            outsider != target,
            forall|g_id: GroupId|
                s.groups.contains_key(g_id)
                    ==> !(s.groups[g_id].members.contains(outsider)
                        && s.groups[g_id].members.contains(target)),
        ensures
            !can_mutate_self_avatar(actor, target),
            can_mutate_self_avatar(target, target),
            !can_view_user_avatar(s, outsider, target),
            can_view_user_avatar(s, target, target),
            (s.managed_persons.contains_key(mp_id)
                && s.managed_persons[mp_id].is_minor
                && !s.managed_persons[mp_id].parental_consent_attested)
                ==> !can_mutate_managed_person_avatar(s, actor, mp_id),
            (s.managed_persons.contains_key(mp_id)
                && s.groups.contains_key(s.managed_persons[mp_id].group_id)
                && !s.groups[s.managed_persons[mp_id].group_id].members.contains(outsider))
                ==> (!can_view_managed_person_avatar(s, outsider, mp_id)
                    && !can_mutate_managed_person_avatar(s, outsider, mp_id)),
            // Surprise Shield Non-Interference: recipient projection always redacts claim & purchase
            (s.presents.contains_key(p_id)
                && s.groups.contains_key(s.presents[p_id].group_id)
                && s.groups[s.presents[p_id].group_id].members.contains(target)
                && is_recipient(s, s.presents[p_id], target))
                ==> match project_present(s, p_id, target) {
                    Some(view) => view.claimed_by.is_none() && !view.purchased,
                    None => false,
                },
            (s.presents.contains_key(p_id)
                && s.groups.contains_key(s.presents[p_id].group_id)
                && s.groups[s.presents[p_id].group_id].members.contains(target)
                && is_recipient(s, s.presents[p_id], target)
                && !can_reveal_own_claims(s.groups[s.presents[p_id].group_id], target))
                ==> match project_my_wishlist_item(s, target, p_id) {
                    Some(view) => view.revealed_claimed_by.is_none() && view.revealed_purchased.is_none(),
                    None => false,
                },
    {
    }

    /// Theorem 50 (Avatar Zero-Orphan Lifecycle Conservation & GDPR Art. 17 Complete Erasure):
    /// Proves that `avatar_store_well_formed` (`stored_files == referenced_avatar_ids` with
    /// zero orphaned files and zero dangling references) is an inductive invariant across
    /// all 6 lifecycle transitions:
    /// 1. User upload / replacement
    /// 2. User avatar deletion
    /// 3. Managed-person upload / replacement
    /// 4. Managed-person deletion
    /// 5. Group deletion (batch managed-person wipe)
    /// 6. GDPR Art. 17 account erasure (user avatar + emptied-group managed-person wipe),
    ///    and guarantees ZERO erased avatar files remain on disk afterward.
    pub proof fn theorem_50_avatar_lifecycle_zero_orphan_conservation(
        st: AvatarStoreState,
        user: UserId,
        mp: ManagedPersonId,
        new_id: nat,
        group_mps: Set<ManagedPersonId>,
    )
        requires
            avatar_store_well_formed(st),
            !st.stored_files.contains(new_id),
        ensures
            avatar_store_well_formed(store_set_user_avatar(st, user, new_id)),
            avatar_store_well_formed(store_delete_user_avatar(st, user)),
            avatar_store_well_formed(store_set_managed_avatar(st, mp, new_id)),
            avatar_store_well_formed(store_delete_managed_person(st, mp)),
            avatar_store_well_formed(store_delete_group_avatars(st, group_mps)),
            avatar_store_well_formed(store_gdpr_art17_erase_user(st, user, group_mps)),
            // Post-erasure completeness: erased user's old avatar file is guaranteed gone from disk
            st.user_avatars.contains_key(user)
                ==> !store_gdpr_art17_erase_user(st, user, group_mps)
                    .stored_files
                    .contains(st.user_avatars[user]),
            // Post-erasure completeness: all emptied-group managed-person avatar files are gone from disk
            forall|em: ManagedPersonId|
                group_mps.contains(em) && st.managed_avatars.contains_key(em)
                    ==> !store_gdpr_art17_erase_user(st, user, group_mps)
                        .stored_files
                        .contains(st.managed_avatars[em]),
    {
        // 1. User set / replace
        let st_u_set = store_set_user_avatar(st, user, new_id);
        assert(st_u_set.stored_files =~= referenced_avatar_ids(st_u_set)) by {
            assert forall|x: nat|
                st_u_set.stored_files.contains(x) <==> referenced_avatar_ids(st_u_set).contains(x)
            by {
                if st_u_set.stored_files.contains(x) {
                    if x == new_id {
                        assert(st_u_set.user_avatars.contains_key(user));
                        assert(st_u_set.user_avatars[user] == new_id);
                        assert(st_u_set.user_avatars.values().contains(new_id));
                    } else {
                        assert(st.stored_files.contains(x));
                        assert(referenced_avatar_ids(st).contains(x));
                        if st.user_avatars.values().contains(x) {
                            let u_w = choose|u_w: UserId|
                                st.user_avatars.contains_key(u_w) && st.user_avatars[u_w] == x;
                            assert(u_w != user);
                            assert(st_u_set.user_avatars.contains_key(u_w));
                            assert(st_u_set.user_avatars[u_w] == x);
                            assert(st_u_set.user_avatars.values().contains(x));
                        } else {
                            assert(st.managed_avatars.values().contains(x));
                            assert(st_u_set.managed_avatars.values().contains(x));
                        }
                    }
                }
                if referenced_avatar_ids(st_u_set).contains(x) {
                    if st_u_set.user_avatars.values().contains(x) {
                        let u_w = choose|u_w: UserId|
                            st_u_set.user_avatars.contains_key(u_w) && st_u_set.user_avatars[u_w] == x;
                        if u_w == user {
                            assert(x == new_id);
                            assert(st_u_set.stored_files.contains(new_id));
                        } else {
                            assert(st.user_avatars.contains_key(u_w));
                            assert(st.user_avatars[u_w] == x);
                            if st.user_avatars.contains_key(user) {
                                assert(st.user_avatars[user] != x);
                            }
                            assert(st.stored_files.contains(x));
                            assert(st_u_set.stored_files.contains(x));
                        }
                    } else {
                        assert(st.managed_avatars.values().contains(x));
                        if st.user_avatars.contains_key(user) {
                            assert(st.user_avatars.values().contains(st.user_avatars[user]));
                            assert(st.user_avatars[user] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_u_set.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_u_set.user_avatars.values().disjoint(st_u_set.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_u_set.user_avatars.values().contains(x)
                    && st_u_set.managed_avatars.values().contains(x))
            by {
                if st_u_set.user_avatars.values().contains(x)
                    && st_u_set.managed_avatars.values().contains(x)
                {
                    let u_w = choose|u_w: UserId|
                        st_u_set.user_avatars.contains_key(u_w) && st_u_set.user_avatars[u_w] == x;
                    if u_w == user {
                        assert(x == new_id);
                        assert(st.stored_files.contains(x));
                    } else {
                        assert(st.user_avatars.values().contains(x));
                    }
                }
            }
        }

        // 2. User delete
        let st_u_del = store_delete_user_avatar(st, user);
        assert(st_u_del.stored_files =~= referenced_avatar_ids(st_u_del)) by {
            assert forall|x: nat|
                st_u_del.stored_files.contains(x) <==> referenced_avatar_ids(st_u_del).contains(x)
            by {
                if st_u_del.stored_files.contains(x) {
                    assert(st.stored_files.contains(x));
                    if st.user_avatars.values().contains(x) {
                        let u_w = choose|u_w: UserId|
                            st.user_avatars.contains_key(u_w) && st.user_avatars[u_w] == x;
                        assert(u_w != user);
                        assert(st_u_del.user_avatars.contains_key(u_w));
                        assert(st_u_del.user_avatars[u_w] == x);
                        assert(st_u_del.user_avatars.values().contains(x));
                    } else {
                        assert(st.managed_avatars.values().contains(x));
                        assert(st_u_del.managed_avatars.values().contains(x));
                    }
                }
                if referenced_avatar_ids(st_u_del).contains(x) {
                    if st_u_del.user_avatars.values().contains(x) {
                        let u_w = choose|u_w: UserId|
                            st_u_del.user_avatars.contains_key(u_w) && st_u_del.user_avatars[u_w] == x;
                        assert(u_w != user);
                        assert(st.user_avatars.contains_key(u_w));
                        assert(st.user_avatars[u_w] == x);
                        if st.user_avatars.contains_key(user) {
                            assert(st.user_avatars[user] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_u_del.stored_files.contains(x));
                    } else {
                        assert(st.managed_avatars.values().contains(x));
                        if st.user_avatars.contains_key(user) {
                            assert(st.user_avatars.values().contains(st.user_avatars[user]));
                            assert(st.user_avatars[user] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_u_del.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_u_del.user_avatars.values().disjoint(st_u_del.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_u_del.user_avatars.values().contains(x)
                    && st_u_del.managed_avatars.values().contains(x))
            by {
                if st_u_del.user_avatars.values().contains(x) {
                    let u_w = choose|u_w: UserId|
                        st_u_del.user_avatars.contains_key(u_w) && st_u_del.user_avatars[u_w] == x;
                    assert(st.user_avatars.contains_key(u_w) && st.user_avatars[u_w] == x);
                    assert(st.user_avatars.values().contains(x));
                }
            }
        }

        // 3. Managed person set / replace
        let st_m_set = store_set_managed_avatar(st, mp, new_id);
        assert(st_m_set.stored_files =~= referenced_avatar_ids(st_m_set)) by {
            assert forall|x: nat|
                st_m_set.stored_files.contains(x) <==> referenced_avatar_ids(st_m_set).contains(x)
            by {
                if st_m_set.stored_files.contains(x) {
                    if x == new_id {
                        assert(st_m_set.managed_avatars.contains_key(mp));
                        assert(st_m_set.managed_avatars[mp] == new_id);
                        assert(st_m_set.managed_avatars.values().contains(new_id));
                    } else {
                        assert(st.stored_files.contains(x));
                        if st.managed_avatars.values().contains(x) {
                            let m_w = choose|m_w: ManagedPersonId|
                                st.managed_avatars.contains_key(m_w) && st.managed_avatars[m_w] == x;
                            assert(m_w != mp);
                            assert(st_m_set.managed_avatars.contains_key(m_w));
                            assert(st_m_set.managed_avatars[m_w] == x);
                            assert(st_m_set.managed_avatars.values().contains(x));
                        } else {
                            assert(st.user_avatars.values().contains(x));
                            assert(st_m_set.user_avatars.values().contains(x));
                        }
                    }
                }
                if referenced_avatar_ids(st_m_set).contains(x) {
                    if st_m_set.managed_avatars.values().contains(x) {
                        let m_w = choose|m_w: ManagedPersonId|
                            st_m_set.managed_avatars.contains_key(m_w)
                                && st_m_set.managed_avatars[m_w] == x;
                        if m_w == mp {
                            assert(x == new_id);
                            assert(st_m_set.stored_files.contains(new_id));
                        } else {
                            assert(st.managed_avatars.contains_key(m_w));
                            assert(st.managed_avatars[m_w] == x);
                            if st.managed_avatars.contains_key(mp) {
                                assert(st.managed_avatars[mp] != x);
                            }
                            assert(st.stored_files.contains(x));
                            assert(st_m_set.stored_files.contains(x));
                        }
                    } else {
                        assert(st.user_avatars.values().contains(x));
                        if st.managed_avatars.contains_key(mp) {
                            assert(st.managed_avatars.values().contains(st.managed_avatars[mp]));
                            assert(st.managed_avatars[mp] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_m_set.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_m_set.user_avatars.values().disjoint(st_m_set.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_m_set.user_avatars.values().contains(x)
                    && st_m_set.managed_avatars.values().contains(x))
            by {
                if st_m_set.user_avatars.values().contains(x)
                    && st_m_set.managed_avatars.values().contains(x)
                {
                    let m_w = choose|m_w: ManagedPersonId|
                        st_m_set.managed_avatars.contains_key(m_w)
                            && st_m_set.managed_avatars[m_w] == x;
                    if m_w == mp {
                        assert(x == new_id);
                        assert(st.stored_files.contains(x));
                    } else {
                        assert(st.managed_avatars.values().contains(x));
                    }
                }
            }
        }

        // 4. Managed person delete
        let st_m_del = store_delete_managed_person(st, mp);
        assert(st_m_del.stored_files =~= referenced_avatar_ids(st_m_del)) by {
            assert forall|x: nat|
                st_m_del.stored_files.contains(x) <==> referenced_avatar_ids(st_m_del).contains(x)
            by {
                if st_m_del.stored_files.contains(x) {
                    assert(st.stored_files.contains(x));
                    if st.managed_avatars.values().contains(x) {
                        let m_w = choose|m_w: ManagedPersonId|
                            st.managed_avatars.contains_key(m_w) && st.managed_avatars[m_w] == x;
                        assert(m_w != mp);
                        assert(st_m_del.managed_avatars.contains_key(m_w));
                        assert(st_m_del.managed_avatars[m_w] == x);
                        assert(st_m_del.managed_avatars.values().contains(x));
                    } else {
                        assert(st.user_avatars.values().contains(x));
                        assert(st_m_del.user_avatars.values().contains(x));
                    }
                }
                if referenced_avatar_ids(st_m_del).contains(x) {
                    if st_m_del.managed_avatars.values().contains(x) {
                        let m_w = choose|m_w: ManagedPersonId|
                            st_m_del.managed_avatars.contains_key(m_w)
                                && st_m_del.managed_avatars[m_w] == x;
                        assert(m_w != mp);
                        assert(st.managed_avatars.contains_key(m_w));
                        assert(st.managed_avatars[m_w] == x);
                        if st.managed_avatars.contains_key(mp) {
                            assert(st.managed_avatars[mp] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_m_del.stored_files.contains(x));
                    } else {
                        assert(st.user_avatars.values().contains(x));
                        if st.managed_avatars.contains_key(mp) {
                            assert(st.managed_avatars.values().contains(st.managed_avatars[mp]));
                            assert(st.managed_avatars[mp] != x);
                        }
                        assert(st.stored_files.contains(x));
                        assert(st_m_del.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_m_del.user_avatars.values().disjoint(st_m_del.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_m_del.user_avatars.values().contains(x)
                    && st_m_del.managed_avatars.values().contains(x))
            by {
                if st_m_del.managed_avatars.values().contains(x) {
                    let m_w = choose|m_w: ManagedPersonId|
                        st_m_del.managed_avatars.contains_key(m_w)
                            && st_m_del.managed_avatars[m_w] == x;
                    assert(st.managed_avatars.contains_key(m_w) && st.managed_avatars[m_w] == x);
                    assert(st.managed_avatars.values().contains(x));
                }
            }
        }

        // 5. Group delete (batch wipe of group_mps)
        let st_g_del = store_delete_group_avatars(st, group_mps);
        assert(st_g_del.stored_files =~= referenced_avatar_ids(st_g_del)) by {
            assert forall|x: nat|
                st_g_del.stored_files.contains(x) <==> referenced_avatar_ids(st_g_del).contains(x)
            by {
                if st_g_del.stored_files.contains(x) {
                    assert(st.stored_files.contains(x));
                    if st.user_avatars.values().contains(x) {
                        assert(st_g_del.user_avatars.values().contains(x));
                    } else {
                        assert(st.managed_avatars.values().contains(x));
                        let m_w = choose|m_w: ManagedPersonId|
                            st.managed_avatars.contains_key(m_w) && st.managed_avatars[m_w] == x;
                        if group_mps.contains(m_w) {
                            assert(st.managed_avatars.restrict(group_mps).contains_key(m_w));
                            assert(st.managed_avatars.restrict(group_mps)[m_w] == x);
                            assert(st.managed_avatars.restrict(group_mps).values().contains(x));
                        }
                        assert(!group_mps.contains(m_w));
                        assert(st_g_del.managed_avatars.contains_key(m_w));
                        assert(st_g_del.managed_avatars[m_w] == x);
                        assert(st_g_del.managed_avatars.values().contains(x));
                    }
                }
                if referenced_avatar_ids(st_g_del).contains(x) {
                    if st_g_del.user_avatars.values().contains(x) {
                        assert(st.user_avatars.values().contains(x));
                        assert(st.stored_files.contains(x));
                        if st.managed_avatars.restrict(group_mps).values().contains(x) {
                            let m_c = choose|m_c: ManagedPersonId|
                                st.managed_avatars.restrict(group_mps).contains_key(m_c)
                                    && st.managed_avatars.restrict(group_mps)[m_c] == x;
                            assert(st.managed_avatars.contains_key(m_c));
                            assert(st.managed_avatars[m_c] == x);
                            assert(st.managed_avatars.values().contains(x));
                        }
                        assert(st_g_del.stored_files.contains(x));
                    } else {
                        let m_w = choose|m_w: ManagedPersonId|
                            st_g_del.managed_avatars.contains_key(m_w)
                                && st_g_del.managed_avatars[m_w] == x;
                        assert(!group_mps.contains(m_w));
                        assert(st.managed_avatars.contains_key(m_w));
                        assert(st.managed_avatars[m_w] == x);
                        assert(st.stored_files.contains(x));
                        if st.managed_avatars.restrict(group_mps).values().contains(x) {
                            let m_c = choose|m_c: ManagedPersonId|
                                st.managed_avatars.restrict(group_mps).contains_key(m_c)
                                    && st.managed_avatars.restrict(group_mps)[m_c] == x;
                            assert(group_mps.contains(m_c));
                            assert(st.managed_avatars.contains_key(m_c));
                            assert(m_c != m_w);
                            assert(st.managed_avatars[m_c] != st.managed_avatars[m_w]);
                        }
                        assert(st_g_del.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_g_del.user_avatars.values().disjoint(st_g_del.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_g_del.user_avatars.values().contains(x)
                    && st_g_del.managed_avatars.values().contains(x))
            by {
                if st_g_del.managed_avatars.values().contains(x) {
                    let m_w = choose|m_w: ManagedPersonId|
                        st_g_del.managed_avatars.contains_key(m_w)
                            && st_g_del.managed_avatars[m_w] == x;
                    assert(st.managed_avatars.contains_key(m_w) && st.managed_avatars[m_w] == x);
                    assert(st.managed_avatars.values().contains(x));
                }
            }
        }

        // 6. GDPR Art. 17 erasure = compose (5) then (2)
        let st_erased = store_delete_user_avatar(st_g_del, user);
        assert(st_erased.stored_files =~= referenced_avatar_ids(st_erased)) by {
            assert forall|x: nat|
                st_erased.stored_files.contains(x) <==> referenced_avatar_ids(st_erased).contains(x)
            by {
                if st_erased.stored_files.contains(x) {
                    assert(st_g_del.stored_files.contains(x));
                    if st_g_del.user_avatars.values().contains(x) {
                        let u_w = choose|u_w: UserId|
                            st_g_del.user_avatars.contains_key(u_w)
                                && st_g_del.user_avatars[u_w] == x;
                        assert(u_w != user);
                        assert(st_erased.user_avatars.contains_key(u_w));
                        assert(st_erased.user_avatars[u_w] == x);
                        assert(st_erased.user_avatars.values().contains(x));
                    } else {
                        assert(st_g_del.managed_avatars.values().contains(x));
                        assert(st_erased.managed_avatars.values().contains(x));
                    }
                }
                if referenced_avatar_ids(st_erased).contains(x) {
                    if st_erased.user_avatars.values().contains(x) {
                        let u_w = choose|u_w: UserId|
                            st_erased.user_avatars.contains_key(u_w)
                                && st_erased.user_avatars[u_w] == x;
                        assert(u_w != user);
                        assert(st_g_del.user_avatars.contains_key(u_w));
                        assert(st_g_del.user_avatars[u_w] == x);
                        if st_g_del.user_avatars.contains_key(user) {
                            assert(st_g_del.user_avatars[user] != x);
                        }
                        assert(st_g_del.stored_files.contains(x));
                        assert(st_erased.stored_files.contains(x));
                    } else {
                        assert(st_g_del.managed_avatars.values().contains(x));
                        if st_g_del.user_avatars.contains_key(user) {
                            assert(st_g_del.user_avatars.values().contains(st_g_del.user_avatars[user]));
                            assert(st_g_del.user_avatars[user] != x);
                        }
                        assert(st_g_del.stored_files.contains(x));
                        assert(st_erased.stored_files.contains(x));
                    }
                }
            }
        }
        assert(st_erased.user_avatars.values().disjoint(st_erased.managed_avatars.values())) by {
            assert forall|x: nat|
                !(st_erased.user_avatars.values().contains(x)
                    && st_erased.managed_avatars.values().contains(x))
            by {
                if st_erased.user_avatars.values().contains(x) {
                    let u_w = choose|u_w: UserId|
                        st_erased.user_avatars.contains_key(u_w) && st_erased.user_avatars[u_w] == x;
                    assert(st_g_del.user_avatars.contains_key(u_w) && st_g_del.user_avatars[u_w] == x);
                    assert(st_g_del.user_avatars.values().contains(x));
                }
            }
        }
    }

    /// Theorem 51 (Image Validation, Metadata-Free Reconstruction & Bounded Disk Storage):
    /// 1. Every accepted & rebuilt avatar is strictly static PNG/JPEG/WebP, `<= 512 KiB`,
    ///    dimensions in `1..=2048`, with ZERO EXIF, ZERO GPS, and ZERO text/comment chunks.
    /// 2. SVG, GIF, HTML, animated images, trailing polyglots, corrupt CRCs, empty payloads,
    ///    and oversized payloads are unconditionally rejected (`None`).
    /// 3. The storage quota guard guarantees global avatar count `<= 2_000` and total bytes
    ///    `<= 200 MiB` (`209_715_200`) across every accepted upload/replace.
    pub proof fn theorem_51_avatar_image_validation_metadata_strip_and_disk_cap(
        c: AvatarImageCandidate,
        rebuilt_len: nat,
        file_count: nat,
        total_bytes: nat,
        is_replacement: bool,
    )
        ensures
            // Dangerous formats, animations, polyglots, bad CRCs, and oversized payloads are always rejected
            (!is_allowed_avatar_format(c.format)
                || c.is_animated
                || c.has_trailing_polyglot
                || !c.crc_valid
                || c.byte_len == 0
                || c.byte_len > AVATAR_MAX_BYTES as nat
                || c.width == 0
                || c.width > AVATAR_MAX_DIM as nat
                || c.height == 0
                || c.height > AVATAR_MAX_DIM as nat)
                ==> rebuild_sanitized_avatar(c, rebuilt_len).is_none(),
            // Every rebuilt output is strictly bounded and 100% EXIF/GPS/text-free
            match rebuild_sanitized_avatar(c, rebuilt_len) {
                Some(out) => is_allowed_avatar_format(out.format)
                    && out.byte_len >= 1
                    && out.byte_len <= AVATAR_MAX_BYTES as nat
                    && out.width >= 1
                    && out.width <= AVATAR_MAX_DIM as nat
                    && out.height >= 1
                    && out.height <= AVATAR_MAX_DIM as nat
                    && !out.exif_present
                    && !out.gps_present
                    && out.text_chunks == 0,
                None => true,
            },
            // Disk quota invariant: every quota-admitted write preserves both global caps
            (quota_allows_avatar_write(file_count, total_bytes, rebuilt_len, is_replacement)
                && rebuild_sanitized_avatar(c, rebuilt_len).is_some())
                ==> (
                    (if is_replacement { file_count } else { file_count + 1 })
                        <= AVATAR_MAX_TOTAL as nat
                        && total_bytes + rebuilt_len <= AVATAR_MAX_STORAGE_BYTES as nat
                ),
    {
    }

    // Verified executable refinements
    pub fn exec_check_avatar_bounds(
        fmt: AvatarFormatKind,
        byte_len: u64,
        width: u64,
        height: u64,
        is_animated: bool,
        has_trailing_polyglot: bool,
        crc_valid: bool,
    ) -> (res: bool)
        ensures
            res == avatar_candidate_accepted(AvatarImageCandidate {
                format: fmt,
                byte_len: byte_len as nat,
                width: width as nat,
                height: height as nat,
                is_animated,
                has_trailing_polyglot,
                crc_valid,
            }),
    {
        let fmt_ok = match fmt {
            AvatarFormatKind::Png | AvatarFormatKind::Jpeg | AvatarFormatKind::Webp => true,
            _ => false,
        };
        fmt_ok
            && byte_len >= 1
            && byte_len <= AVATAR_MAX_BYTES
            && width >= 1
            && width <= AVATAR_MAX_DIM
            && height >= 1
            && height <= AVATAR_MAX_DIM
            && !is_animated
            && !has_trailing_polyglot
            && crc_valid
    }

    pub fn exec_check_avatar_quota(
        file_count: u64,
        total_bytes: u64,
        new_bytes: u64,
        is_replacement: bool,
    ) -> (res: bool)
        requires
            file_count <= 1_000_000_000u64,
            total_bytes <= 1_000_000_000_000u64,
            new_bytes <= AVATAR_MAX_BYTES,
        ensures
            res == quota_allows_avatar_write(
                file_count as nat,
                total_bytes as nat,
                new_bytes as nat,
                is_replacement,
            ),
    {
        let projected_count = if is_replacement { file_count } else { file_count + 1 };
        let projected_bytes = total_bytes + new_bytes;
        projected_count <= AVATAR_MAX_TOTAL && projected_bytes <= AVATAR_MAX_STORAGE_BYTES
    }

    pub fn scenario_avatar_invariants() {
        // Valid 256x256 WebP accepted
        let ok_webp = exec_check_avatar_bounds(
            AvatarFormatKind::Webp,
            24_576,
            256,
            256,
            false,
            false,
            true,
        );
        // SVG rejected
        let bad_svg = exec_check_avatar_bounds(
            AvatarFormatKind::Svg,
            512,
            256,
            256,
            false,
            false,
            true,
        );
        // Animated APNG rejected
        let bad_apng = exec_check_avatar_bounds(
            AvatarFormatKind::Png,
            10_000,
            256,
            256,
            true,
            false,
            true,
        );
        // Oversized > 512 KiB rejected
        let bad_size = exec_check_avatar_bounds(
            AvatarFormatKind::Jpeg,
            AVATAR_MAX_BYTES + 1,
            256,
            256,
            false,
            false,
            true,
        );
        // Trailing polyglot rejected
        let bad_poly = exec_check_avatar_bounds(
            AvatarFormatKind::Jpeg,
            8_192,
            256,
            256,
            false,
            true,
            true,
        );
        // Disk quota allows write under cap and blocks at cap
        let quota_ok = exec_check_avatar_quota(1_999, 100_000_000, 24_576, false);
        let quota_replace_at_cap = exec_check_avatar_quota(2_000, 100_000_000, 24_576, true);
        let quota_overflow = exec_check_avatar_quota(2_000, 100_000_000, 24_576, false);
        let quota_bytes_overflow =
            exec_check_avatar_quota(10, AVATAR_MAX_STORAGE_BYTES, 1, false);

        assert(ok_webp && !bad_svg && !bad_apng && !bad_size && !bad_poly);
        assert(quota_ok && quota_replace_at_cap && !quota_overflow && !quota_bytes_overflow);
    }
}

// ============================================================================
// 14. Global & Faceted Search Privacy, Partition Soundness & UI/UX Consistency
//     (Theorems 52–56)
// ============================================================================

pub mod search_and_ux_consistency_proofs {
    use super::*;
    use super::i18n_proofs::*;
    use super::visual_layout_proofs::*;

    // Canonical constants mechanically synced with src/domain/search.rs, dto.rs, and static/js/list_tools.js
    pub const SEARCH_MAX_RAW_QUERY_BYTES: u64 = 1024;
    pub const SEARCH_MAX_FILTER_PARAM_BYTES: u64 = 128;
    pub const SEARCH_MAX_RAW_QUERY_STRING_BYTES: u64 = 4096;
    pub const SEARCH_MAX_QUERY_LEN: u64 = 200;
    pub const SEARCH_MAX_TOKENS: u64 = 10;
    pub const SEARCH_DEFAULT_LIMIT: u64 = 40;
    pub const SEARCH_MAX_LIMIT: u64 = 100;

    pub const LIST_TOOLBAR_MIN_ITEMS: u64 = 3;
    pub const MAX_TOOLBAR_PRIMARY_CONTROLS: u64 = 4;
    pub const TOOLBAR_MAX_HEIGHT_PX: u64 = 64;
    pub const TOOLBAR_HEIGHT_VARIANCE_MAX_PX: u64 = 4;
    pub const DESKTOP_HEADER_MAX_HEIGHT_PX: u64 = 88;
    pub const UNIVERSAL_LIST_SURFACE_COUNT: u64 = 10;

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchEntityKind {
        MyWish,
        OtherWish,
        Buying,
        Person,
        Subgroup,
        Group,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchClaimStatus {
        Available,
        ClaimedByMe,
        ClaimedByOther,
        Purchased,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchStatusFilter {
        All,
        Available,
        ClaimedByMe,
        ClaimedByOther,
        Purchased,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchPriceFilter {
        Any,
        Priced,
        Unpriced,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchPriceBucket {
        Under25,
        From25To50,
        From50To100,
        Over100,
        Unpriced,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchError {
        InvalidQuery,
        /// Single uniform rejection for both non-existent AND unauthorized `group_id`
        /// (eliminates group-existence side-channel oracle structurally).
        GroupNotFoundOrForbidden,
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum SearchItemId {
        PresentItem(PresentId),
        MemberItem(GroupId, UserId),
        ManagedPersonItem(ManagedPersonId),
        SubgroupItem(SubgroupId),
        GroupItem(GroupId),
    }

    pub ghost struct SearchQuery {
        pub raw_query_bytes: nat,
        pub query_len: nat,
        pub token_count: nat,
        pub limit: nat,
        /// Empty set means all entity kinds; non-empty set means multi-entity union (`?entity=a,b`).
        pub entity_filter: Set<SearchEntityKind>,
        pub group_filter: Option<GroupId>,
        pub status_filter: SearchStatusFilter,
        pub price_filter: SearchPriceFilter,
        pub min_price_cents: Option<nat>,
        pub max_price_cents: Option<nat>,
    }

    /// Asymmetric scoring model: `present_score` MAY inspect `Option<UserId>` (models
    /// `claimed_by_name` search on others' wishes), while Stage 1 ALWAYS passes `None`
    /// for Surprise-Shielded `MyWish` presents.
    pub ghost struct SearchScoringModel {
        pub present_score: spec_fn(ContentId, Option<UserId>) -> nat,
        pub member_score: spec_fn(GroupId, UserId) -> nat,
        pub mp_score: spec_fn(ManagedPersonId) -> nat,
        pub sg_score: spec_fn(SubgroupId) -> nat,
        pub group_score: spec_fn(GroupId) -> nat,
    }

    pub ghost struct SearchResultItem {
        pub item_id: SearchItemId,
        pub rank_key: nat,
        pub entity_kind: SearchEntityKind,
        pub group_id: GroupId,
        pub score: nat,
        pub price_cents: Option<nat>,
        pub claim_status: Option<SearchClaimStatus>,
    }

    pub ghost struct SearchFacets {
        pub by_entity: Map<SearchEntityKind, nat>,
        pub by_group: Map<GroupId, nat>,
        pub by_status: Map<SearchClaimStatus, nat>,
        pub price_buckets: Map<SearchPriceBucket, nat>,
    }

    pub ghost struct SearchResponse {
        pub total_matches: nat,
        pub all_matches: Seq<SearchResultItem>,
        pub results: Seq<SearchResultItem>,
        pub facets: SearchFacets,
    }

    pub open spec fn search_query_valid(q: SearchQuery) -> bool {
        q.raw_query_bytes <= SEARCH_MAX_RAW_QUERY_BYTES as nat
            && q.query_len <= SEARCH_MAX_QUERY_LEN as nat
            && q.token_count <= SEARCH_MAX_TOKENS as nat
            && q.limit >= 1
            && q.limit <= SEARCH_MAX_LIMIT as nat
            && !(q.min_price_cents.is_some()
                && q.max_price_cents.is_some()
                && q.min_price_cents.unwrap() > q.max_price_cents.unwrap())
            && !(q.price_filter == SearchPriceFilter::Unpriced
                && (q.min_price_cents.is_some() || q.max_price_cents.is_some()))
    }

    pub open spec fn is_wish_entity(kind: SearchEntityKind) -> bool {
        match kind {
            SearchEntityKind::MyWish | SearchEntityKind::OtherWish | SearchEntityKind::Buying => true,
            _ => false,
        }
    }

    pub open spec fn classify_price_bucket(price_cents: Option<nat>) -> SearchPriceBucket {
        match price_cents {
            None => SearchPriceBucket::Unpriced,
            Some(c) if c < 2500 => SearchPriceBucket::Under25,
            Some(c) if c < 5000 => SearchPriceBucket::From25To50,
            Some(c) if c < 10000 => SearchPriceBucket::From50To100,
            Some(_) => SearchPriceBucket::Over100,
        }
    }

    pub open spec fn status_filter_matches(f: SearchStatusFilter, st: SearchClaimStatus) -> bool {
        match f {
            SearchStatusFilter::All => true,
            SearchStatusFilter::Available => st == SearchClaimStatus::Available,
            SearchStatusFilter::ClaimedByMe => st == SearchClaimStatus::ClaimedByMe,
            SearchStatusFilter::ClaimedByOther => st == SearchClaimStatus::ClaimedByOther,
            SearchStatusFilter::Purchased => st == SearchClaimStatus::Purchased,
        }
    }

    pub open spec fn price_filter_matches(
        q: SearchQuery,
        kind: SearchEntityKind,
        price_cents: Option<nat>,
    ) -> bool {
        let has_bounds = q.min_price_cents.is_some() || q.max_price_cents.is_some();
        if q.price_filter == SearchPriceFilter::Any && !has_bounds {
            true
        } else if !is_wish_entity(kind) {
            false
        } else {
            let presence_ok = match q.price_filter {
                SearchPriceFilter::Any => true,
                SearchPriceFilter::Priced => price_cents.is_some(),
                SearchPriceFilter::Unpriced => price_cents.is_none(),
            };
            let bounds_ok = if !has_bounds {
                true
            } else {
                match price_cents {
                    None => false,
                    Some(c) =>
                        (q.min_price_cents.is_none() || c >= q.min_price_cents.unwrap())
                            && (q.max_price_cents.is_none() || c <= q.max_price_cents.unwrap()),
                }
            };
            presence_ok && bounds_ok
        }
    }

    pub open spec fn classify_non_recipient_status(p: Present, viewer: UserId) -> SearchClaimStatus {
        match p.claimed_by {
            None => SearchClaimStatus::Available,
            Some(_) if p.purchased => SearchClaimStatus::Purchased,
            Some(cid) if cid == viewer => SearchClaimStatus::ClaimedByMe,
            Some(_) => SearchClaimStatus::ClaimedByOther,
        }
    }

    pub open spec fn present_target_valid_in_group(s: SystemState, p: Present) -> bool {
        s.groups.contains_key(p.group_id) && match p.target {
            RecipientTarget::AccountUser(u) => s.groups[p.group_id].members.contains(u),
            RecipientTarget::ManagedPerson(mp) =>
                s.managed_persons.contains_key(mp) && s.managed_persons[mp].group_id == p.group_id,
            RecipientTarget::Subgroup(sg) =>
                s.subgroups.contains_key(sg) && s.subgroups[sg].group_id == p.group_id,
        }
    }

    /// Stage 1: Authorized, dangling-filtered, text-matched base item projection (before facets).
    /// Unconditionally enforces Surprise Shield on `is_recipient(s, p, viewer)` regardless of
    /// `group.admin_reveal_own_claims` and passes `None` as the claimer argument to `present_score`.
    pub open spec fn project_base_item(
        s: SystemState,
        viewer: UserId,
        query_len: nat,
        id: SearchItemId,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    ) -> Option<SearchResultItem> {
        match id {
            SearchItemId::PresentItem(p_id) => {
                if !s.presents.contains_key(p_id) {
                    None
                } else {
                    let p = s.presents[p_id];
                    let gid = p.group_id;
                    if !s.groups.contains_key(gid)
                        || !s.groups[gid].members.contains(viewer)
                        || !present_target_valid_in_group(s, p)
                    {
                        None
                    } else if is_recipient(s, p, viewer) {
                        // UNCONDITIONAL SURPRISE SHIELD: never reads p.claimed_by / p.purchased
                        // or group.admin_reveal_own_claims; passes None to present_score!
                        let sc = (scoring.present_score)(p.content_id, None);
                        if query_len > 0 && sc == 0 {
                            None
                        } else {
                            Some(SearchResultItem {
                                item_id: id,
                                rank_key: rank_fn(id),
                                entity_kind: SearchEntityKind::MyWish,
                                group_id: gid,
                                score: sc,
                                price_cents: p.price_cents,
                                claim_status: None,
                            })
                        }
                    } else {
                        let sc = (scoring.present_score)(p.content_id, p.claimed_by);
                        if query_len > 0 && sc == 0 {
                            None
                        } else {
                            let st = classify_non_recipient_status(p, viewer);
                            let kind = if p.claimed_by == Some(viewer) {
                                SearchEntityKind::Buying
                            } else {
                                SearchEntityKind::OtherWish
                            };
                            Some(SearchResultItem {
                                item_id: id,
                                rank_key: rank_fn(id),
                                entity_kind: kind,
                                group_id: gid,
                                score: sc,
                                price_cents: p.price_cents,
                                claim_status: Some(st),
                            })
                        }
                    }
                }
            }
            SearchItemId::MemberItem(gid, uid) => {
                if !s.groups.contains_key(gid)
                    || !s.groups[gid].members.contains(viewer)
                    || !s.groups[gid].members.contains(uid)
                {
                    None
                } else {
                    let sc = (scoring.member_score)(gid, uid);
                    if query_len > 0 && sc == 0 {
                        None
                    } else {
                        Some(SearchResultItem {
                            item_id: id,
                            rank_key: rank_fn(id),
                            entity_kind: SearchEntityKind::Person,
                            group_id: gid,
                            score: sc,
                            price_cents: None,
                            claim_status: None,
                        })
                    }
                }
            }
            SearchItemId::ManagedPersonItem(mp_id) => {
                if !s.managed_persons.contains_key(mp_id) {
                    None
                } else {
                    let gid = s.managed_persons[mp_id].group_id;
                    if !s.groups.contains_key(gid) || !s.groups[gid].members.contains(viewer) {
                        None
                    } else {
                        let sc = (scoring.mp_score)(mp_id);
                        if query_len > 0 && sc == 0 {
                            None
                        } else {
                            Some(SearchResultItem {
                                item_id: id,
                                rank_key: rank_fn(id),
                                entity_kind: SearchEntityKind::Person,
                                group_id: gid,
                                score: sc,
                                price_cents: None,
                                claim_status: None,
                            })
                        }
                    }
                }
            }
            SearchItemId::SubgroupItem(sg_id) => {
                if !s.subgroups.contains_key(sg_id) {
                    None
                } else {
                    let gid = s.subgroups[sg_id].group_id;
                    if !s.groups.contains_key(gid) || !s.groups[gid].members.contains(viewer) {
                        None
                    } else {
                        let sc = (scoring.sg_score)(sg_id);
                        if query_len > 0 && sc == 0 {
                            None
                        } else {
                            Some(SearchResultItem {
                                item_id: id,
                                rank_key: rank_fn(id),
                                entity_kind: SearchEntityKind::Subgroup,
                                group_id: gid,
                                score: sc,
                                price_cents: None,
                                claim_status: None,
                            })
                        }
                    }
                }
            }
            SearchItemId::GroupItem(gid) => {
                if !s.groups.contains_key(gid) || !s.groups[gid].members.contains(viewer) {
                    None
                } else {
                    let sc = (scoring.group_score)(gid);
                    if query_len > 0 && sc == 0 {
                        None
                    } else {
                        Some(SearchResultItem {
                            item_id: id,
                            rank_key: rank_fn(id),
                            entity_kind: SearchEntityKind::Group,
                            group_id: gid,
                            score: sc,
                            price_cents: None,
                            claim_status: None,
                        })
                    }
                }
            }
        }
    }

    pub open spec fn collect_base_matches(
        s: SystemState,
        viewer: UserId,
        query_len: nat,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    ) -> Seq<SearchResultItem>
        decreases candidates.len(),
    {
        if candidates.len() == 0 {
            Seq::empty()
        } else {
            let prefix = collect_base_matches(s, viewer, query_len, candidates.drop_last(), scoring, rank_fn);
            match project_base_item(s, viewer, query_len, candidates.last(), scoring, rank_fn) {
                Some(item) => prefix.push(item),
                None => prefix,
            }
        }
    }

    // Stage 2: Composable Facet Predicates (for Disjunctive Exclude-Self Facets)

    pub open spec fn passes_entity_filter(q: SearchQuery, r: SearchResultItem) -> bool {
        q.entity_filter.is_empty() || q.entity_filter.contains(r.entity_kind)
    }

    pub open spec fn passes_group_filter(q: SearchQuery, r: SearchResultItem) -> bool {
        q.group_filter.is_none() || q.group_filter.unwrap() == r.group_id
    }

    pub open spec fn passes_status_filter(q: SearchQuery, r: SearchResultItem) -> bool {
        if q.status_filter == SearchStatusFilter::All {
            true
        } else {
            match r.claim_status {
                None => false,
                Some(st) => status_filter_matches(q.status_filter, st),
            }
        }
    }

    pub open spec fn passes_price_filter(q: SearchQuery, r: SearchResultItem) -> bool {
        price_filter_matches(q, r.entity_kind, r.price_cents)
    }

    pub open spec fn passes_all_facets(q: SearchQuery, r: SearchResultItem) -> bool {
        passes_entity_filter(q, r)
            && passes_group_filter(q, r)
            && passes_status_filter(q, r)
            && passes_price_filter(q, r)
    }

    pub open spec fn seq_filter_pred<A>(xs: Seq<A>, pred: spec_fn(A) -> bool) -> Seq<A>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            Seq::empty()
        } else {
            let rest = seq_filter_pred(xs.drop_last(), pred);
            if pred(xs.last()) {
                rest.push(xs.last())
            } else {
                rest
            }
        }
    }

    pub open spec fn pool_for_entity_facet(base: Seq<SearchResultItem>, q: SearchQuery) -> Seq<SearchResultItem> {
        seq_filter_pred(base, |r: SearchResultItem|
            passes_group_filter(q, r) && passes_status_filter(q, r) && passes_price_filter(q, r)
        )
    }

    pub open spec fn pool_for_group_facet(base: Seq<SearchResultItem>, q: SearchQuery) -> Seq<SearchResultItem> {
        seq_filter_pred(base, |r: SearchResultItem|
            passes_entity_filter(q, r) && passes_status_filter(q, r) && passes_price_filter(q, r)
        )
    }

    pub open spec fn pool_for_status_facet(base: Seq<SearchResultItem>, q: SearchQuery) -> Seq<SearchResultItem> {
        seq_non_recipient_wishes(seq_filter_pred(base, |r: SearchResultItem|
            passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_price_filter(q, r)
        ))
    }

    pub open spec fn pool_for_price_facet(base: Seq<SearchResultItem>, q: SearchQuery) -> Seq<SearchResultItem> {
        seq_wish_items(seq_filter_pred(base, |r: SearchResultItem|
            passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_status_filter(q, r)
        ))
    }

    pub open spec fn item_before_or_eq(a: SearchResultItem, b: SearchResultItem) -> bool {
        a.score > b.score || (a.score == b.score && a.rank_key <= b.rank_key)
    }

    pub open spec fn insert_sorted(
        xs: Seq<SearchResultItem>,
        x: SearchResultItem,
    ) -> Seq<SearchResultItem>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            seq![x]
        } else if item_before_or_eq(x, xs[0]) {
            seq![x] + xs
        } else {
            seq![xs[0]] + insert_sorted(xs.subrange(1, xs.len() as int), x)
        }
    }

    pub open spec fn sort_search_results(xs: Seq<SearchResultItem>) -> Seq<SearchResultItem>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            Seq::empty()
        } else {
            insert_sorted(sort_search_results(xs.drop_last()), xs.last())
        }
    }

    pub open spec fn seq_filter_by_key<A, K>(
        xs: Seq<A>,
        key_fn: spec_fn(A) -> K,
        k: K,
    ) -> Seq<A>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            Seq::empty()
        } else {
            let rest = seq_filter_by_key(xs.drop_last(), key_fn, k);
            if key_fn(xs.last()) == k {
                rest.push(xs.last())
            } else {
                rest
            }
        }
    }

    pub open spec fn seq_non_recipient_wishes(xs: Seq<SearchResultItem>) -> Seq<SearchResultItem>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            Seq::empty()
        } else {
            let rest = seq_non_recipient_wishes(xs.drop_last());
            if xs.last().claim_status.is_some() {
                rest.push(xs.last())
            } else {
                rest
            }
        }
    }

    pub open spec fn seq_wish_items(xs: Seq<SearchResultItem>) -> Seq<SearchResultItem>
        decreases xs.len(),
    {
        if xs.len() == 0 {
            Seq::empty()
        } else {
            let rest = seq_wish_items(xs.drop_last());
            if is_wish_entity(xs.last().entity_kind) {
                rest.push(xs.last())
            } else {
                rest
            }
        }
    }

    pub open spec fn viewer_member_groups(s: SystemState, viewer: UserId) -> Set<GroupId> {
        s.groups.dom().filter(|g: GroupId| s.groups[g].members.contains(viewer))
    }

    pub open spec fn all_entity_kinds() -> Seq<SearchEntityKind> {
        seq![
            SearchEntityKind::MyWish,
            SearchEntityKind::OtherWish,
            SearchEntityKind::Buying,
            SearchEntityKind::Person,
            SearchEntityKind::Subgroup,
            SearchEntityKind::Group,
        ]
    }

    pub open spec fn all_claim_statuses() -> Seq<SearchClaimStatus> {
        seq![
            SearchClaimStatus::Available,
            SearchClaimStatus::ClaimedByMe,
            SearchClaimStatus::ClaimedByOther,
            SearchClaimStatus::Purchased,
        ]
    }

    pub open spec fn all_price_buckets() -> Seq<SearchPriceBucket> {
        seq![
            SearchPriceBucket::Under25,
            SearchPriceBucket::From25To50,
            SearchPriceBucket::From50To100,
            SearchPriceBucket::Over100,
            SearchPriceBucket::Unpriced,
        ]
    }

    /// True Disjunctive (Exclude-Self) Facet Computation matching `src/domain/search.rs`.
    pub open spec fn compute_disjunctive_facets(
        base: Seq<SearchResultItem>,
        q: SearchQuery,
        member_groups: Set<GroupId>,
    ) -> SearchFacets {
        let p_entity = pool_for_entity_facet(base, q);
        let p_group = pool_for_group_facet(base, q);
        let p_status = pool_for_status_facet(base, q);
        let p_price = pool_for_price_facet(base, q);
        SearchFacets {
            by_entity: Map::new(
                all_entity_kinds().to_set(),
                |e: SearchEntityKind| seq_filter_by_key(p_entity, |r: SearchResultItem| r.entity_kind, e).len(),
            ),
            by_group: Map::new(
                member_groups,
                |g: GroupId| seq_filter_by_key(p_group, |r: SearchResultItem| r.group_id, g).len(),
            ),
            by_status: Map::new(
                all_claim_statuses().to_set(),
                |st: SearchClaimStatus|
                    seq_filter_by_key(p_status, |r: SearchResultItem| r.claim_status.unwrap(), st).len(),
            ),
            price_buckets: Map::new(
                all_price_buckets().to_set(),
                |b: SearchPriceBucket|
                    seq_filter_by_key(p_price, |r: SearchResultItem| classify_price_bucket(r.price_cents), b).len(),
            ),
        }
    }

    pub open spec fn execute_search(
        s: SystemState,
        viewer: UserId,
        q: SearchQuery,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    ) -> Result<SearchResponse, SearchError> {
        if !search_query_valid(q) {
            Err(SearchError::InvalidQuery)
        } else if q.group_filter.is_some()
            && (!s.groups.contains_key(q.group_filter.unwrap())
                || !s.groups[q.group_filter.unwrap()].members.contains(viewer))
        {
            Err(SearchError::GroupNotFoundOrForbidden)
        } else {
            let base = collect_base_matches(s, viewer, q.query_len, candidates, scoring, rank_fn);
            let matched = seq_filter_pred(base, |r: SearchResultItem| passes_all_facets(q, r));
            let sorted = sort_search_results(matched);
            let take_n = if sorted.len() <= q.limit { sorted.len() } else { q.limit };
            let results = sorted.subrange(0, take_n as int);
            let facets = compute_disjunctive_facets(base, q, viewer_member_groups(s, viewer));
            Ok(SearchResponse {
                total_matches: sorted.len(),
                all_matches: sorted,
                results,
                facets,
            })
        }
    }

    /// Multi-present Surprise Shield equivalence relation: two states differ ONLY in:
    /// 1. `(claimed_by, purchased)` of presents where `is_recipient(s1, p, viewer)` holds, AND/OR
    /// 2. `group.admin_reveal_own_claims` on ANY group (proving search is unconditionally
    ///    indifferent to the admin reveal toggle!).
    pub open spec fn states_differ_only_in_recipient_claims(
        s1: SystemState,
        s2: SystemState,
        viewer: UserId,
    ) -> bool {
        s1.groups.dom() =~= s2.groups.dom()
            && (forall|gid: GroupId|
                #![trigger s1.groups[gid]]
                #![trigger s2.groups[gid]]
                s1.groups.contains_key(gid) ==> {
                    let g1 = s1.groups[gid];
                    let g2 = s2.groups[gid];
                    g1.id == g2.id
                        && g1.created_by == g2.created_by
                        && g1.members == g2.members
                        && g1.admins == g2.admins
                })
            && s1.managed_persons == s2.managed_persons
            && s1.subgroups == s2.subgroups
            && s1.budgets == s2.budgets
            && s1.mail_prefs == s2.mail_prefs
            && s1.consents == s2.consents
            && s1.presents.dom() =~= s2.presents.dom()
            && forall|p_id: PresentId|
                #![trigger s1.presents[p_id]]
                #![trigger s2.presents[p_id]]
                s1.presents.contains_key(p_id) ==> {
                    let p1 = s1.presents[p_id];
                    let p2 = s2.presents[p_id];
                    if is_recipient(s1, p1, viewer) {
                        p1.id == p2.id
                            && p1.group_id == p2.group_id
                            && p1.target == p2.target
                            && p1.created_by == p2.created_by
                            && p1.content_id == p2.content_id
                            && p1.price_cents == p2.price_cents
                    } else {
                        p1 == p2
                    }
                }
    }

    proof fn lemma_seq_filter_pred_preserves_forall<A>(
        xs: Seq<A>,
        filter: spec_fn(A) -> bool,
        inv: spec_fn(A) -> bool,
    )
        requires
            forall|i: int| 0 <= i < xs.len() ==> inv(#[trigger] xs[i]),
        ensures
            forall|i: int| 0 <= i < seq_filter_pred(xs, filter).len()
                ==> inv(#[trigger] seq_filter_pred(xs, filter)[i]),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            assert forall|i: int| 0 <= i < init.len() implies inv(#[trigger] init[i]) by {
                assert(0 <= i < xs.len());
                assert(init[i] == xs[i]);
            }
            lemma_seq_filter_pred_preserves_forall(init, filter, inv);
            let sub = seq_filter_pred(init, filter);
            let res = seq_filter_pred(xs, filter);
            assert(xs.last() == xs[xs.len() - 1]);
            assert forall|i: int| 0 <= i < res.len() implies inv(#[trigger] res[i]) by {
                if i < sub.len() {
                    assert(res[i] == sub[i]);
                } else {
                    assert(res[i] == xs.last());
                }
            }
        }
    }

    proof fn lemma_seq_filter_pred_ext<A>(
        xs: Seq<A>,
        p1: spec_fn(A) -> bool,
        p2: spec_fn(A) -> bool,
    )
        requires
            forall|i: int| 0 <= i < xs.len() ==> p1(#[trigger] xs[i]) == p2(xs[i]),
        ensures
            seq_filter_pred(xs, p1) =~= seq_filter_pred(xs, p2),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            assert forall|i: int| 0 <= i < init.len() implies p1(#[trigger] init[i]) == p2(init[i]) by {
                assert(init[i] == xs[i]);
            }
            lemma_seq_filter_pred_ext(init, p1, p2);
            assert(xs.last() == xs[xs.len() - 1]);
        }
    }

    proof fn lemma_insert_sorted_preserves_forall(
        xs: Seq<SearchResultItem>,
        x: SearchResultItem,
        pred: spec_fn(SearchResultItem) -> bool,
    )
        requires
            pred(x),
            forall|i: int| 0 <= i < xs.len() ==> pred(#[trigger] xs[i]),
        ensures
            insert_sorted(xs, x).len() == xs.len() + 1,
            forall|i: int| 0 <= i < insert_sorted(xs, x).len() ==> pred(#[trigger] insert_sorted(xs, x)[i]),
        decreases xs.len(),
    {
        if xs.len() == 0 {
        } else if item_before_or_eq(x, xs[0]) {
            let res = seq![x] + xs;
            assert forall|i: int| 0 <= i < res.len() implies pred(#[trigger] res[i]) by {
                if i == 0 {
                } else {
                    assert(res[i] == xs[i - 1]);
                }
            }
        } else {
            let tail = xs.subrange(1, xs.len() as int);
            assert forall|i: int| 0 <= i < tail.len() implies pred(#[trigger] tail[i]) by {
                assert(tail[i] == xs[i + 1]);
            }
            lemma_insert_sorted_preserves_forall(tail, x, pred);
            let sub = insert_sorted(tail, x);
            let res = seq![xs[0]] + sub;
            assert forall|i: int| 0 <= i < res.len() implies pred(#[trigger] res[i]) by {
                if i == 0 {
                    assert(res[0] == xs[0]);
                } else {
                    assert(res[i] == sub[i - 1]);
                }
            }
        }
    }

    proof fn lemma_sort_preserves_forall(
        xs: Seq<SearchResultItem>,
        pred: spec_fn(SearchResultItem) -> bool,
    )
        requires
            forall|i: int| 0 <= i < xs.len() ==> pred(#[trigger] xs[i]),
        ensures
            sort_search_results(xs).len() == xs.len(),
            forall|i: int| 0 <= i < sort_search_results(xs).len() ==> pred(#[trigger] sort_search_results(xs)[i]),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            assert forall|i: int| 0 <= i < init.len() implies pred(#[trigger] init[i]) by {
                assert(init[i] == xs[i]);
            }
            lemma_sort_preserves_forall(init, pred);
            assert(xs.last() == xs[xs.len() - 1]);
            lemma_insert_sorted_preserves_forall(sort_search_results(init), xs.last(), pred);
        }
    }

    proof fn lemma_collect_base_non_interference(
        s1: SystemState,
        s2: SystemState,
        viewer: UserId,
        query_len: nat,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    )
        requires
            states_differ_only_in_recipient_claims(s1, s2, viewer),
        ensures
            collect_base_matches(s1, viewer, query_len, candidates, scoring, rank_fn)
                =~= collect_base_matches(s2, viewer, query_len, candidates, scoring, rank_fn),
        decreases candidates.len(),
    {
        if candidates.len() > 0 {
            lemma_collect_base_non_interference(
                s1,
                s2,
                viewer,
                query_len,
                candidates.drop_last(),
                scoring,
                rank_fn,
            );
            let id = candidates.last();
            match id {
                SearchItemId::PresentItem(p_id) => {
                    if s1.presents.contains_key(p_id) {
                        assert(s2.presents.contains_key(p_id));
                        let p1 = s1.presents[p_id];
                        let p2 = s2.presents[p_id];
                        assert(is_recipient(s1, p1, viewer) == is_recipient(s2, p2, viewer));
                        assert(present_target_valid_in_group(s1, p1) == present_target_valid_in_group(s2, p2));
                    }
                }
                _ => {}
            }
            assert(project_base_item(s1, viewer, query_len, id, scoring, rank_fn)
                == project_base_item(s2, viewer, query_len, id, scoring, rank_fn));
        }
    }

    proof fn lemma_collect_base_invariants(
        s: SystemState,
        viewer: UserId,
        query_len: nat,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    )
        ensures
            forall|i: int|
                0 <= i < collect_base_matches(s, viewer, query_len, candidates, scoring, rank_fn).len() ==> {
                    let r = #[trigger] collect_base_matches(s, viewer, query_len, candidates, scoring, rank_fn)[i];
                    s.groups.contains_key(r.group_id)
                        && s.groups[r.group_id].members.contains(viewer)
                        && (r.entity_kind == SearchEntityKind::MyWish ==> r.claim_status.is_none())
                        && (r.claim_status.is_some() <==> (r.entity_kind == SearchEntityKind::OtherWish
                            || r.entity_kind == SearchEntityKind::Buying))
                        && (match r.item_id {
                            SearchItemId::PresentItem(pid) =>
                                s.presents.contains_key(pid)
                                    && present_target_valid_in_group(s, s.presents[pid]),
                            _ => true,
                        })
                },
        decreases candidates.len(),
    {
        if candidates.len() > 0 {
            lemma_collect_base_invariants(s, viewer, query_len, candidates.drop_last(), scoring, rank_fn);
        }
    }

    /// Theorem 52 (Global & Local Search Surprise Shield Observational Non-Interference):
    /// Flipping `(claimed_by, purchased)` on ANY subset of personal or subgroup wishes where
    /// `is_recipient(s, p, viewer)` holds — AND/OR flipping `group.admin_reveal_own_claims` on
    /// ANY group — produces IDENTICAL search results, relevance scores (even under asymmetric
    /// `present_score` that reads `claimed_by` on others' wishes), deterministic ordering,
    /// and ALL 4 disjunctive facet maps (`by_entity`, `by_group`, `by_status`, `price_buckets`),
    /// and every `MyWish` item unconditionally redacts `claim_status == None`.
    pub proof fn theorem_52_search_surprise_shield_non_interference(
        s1: SystemState,
        s2: SystemState,
        viewer: UserId,
        q: SearchQuery,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    )
        requires
            states_differ_only_in_recipient_claims(s1, s2, viewer),
        ensures
            execute_search(s1, viewer, q, candidates, scoring, rank_fn)
                == execute_search(s2, viewer, q, candidates, scoring, rank_fn),
            match execute_search(s1, viewer, q, candidates, scoring, rank_fn) {
                Ok(resp) => {
                    (forall|i: int| 0 <= i < resp.all_matches.len() ==> (
                        (#[trigger] resp.all_matches[i]).entity_kind == SearchEntityKind::MyWish
                            ==> resp.all_matches[i].claim_status.is_none()
                    ))
                    && (forall|i: int| 0 <= i < resp.results.len() ==> (
                        (#[trigger] resp.results[i]).entity_kind == SearchEntityKind::MyWish
                            ==> resp.results[i].claim_status.is_none()
                    ))
                }
                Err(_) => true,
            },
    {
        lemma_collect_base_non_interference(s1, s2, viewer, q.query_len, candidates, scoring, rank_fn);
        assert(viewer_member_groups(s1, viewer) =~= viewer_member_groups(s2, viewer));
        lemma_collect_base_invariants(s1, viewer, q.query_len, candidates, scoring, rank_fn);
        let pred = |r: SearchResultItem| r.entity_kind == SearchEntityKind::MyWish ==> r.claim_status.is_none();
        let base = collect_base_matches(s1, viewer, q.query_len, candidates, scoring, rank_fn);
        let matched = seq_filter_pred(base, |r: SearchResultItem| passes_all_facets(q, r));
        lemma_seq_filter_pred_preserves_forall(base, |r: SearchResultItem| passes_all_facets(q, r), pred);
        lemma_sort_preserves_forall(matched, pred);
    }

    proof fn lemma_filter_empty_when_key_absent<A, K>(
        xs: Seq<A>,
        key_fn: spec_fn(A) -> K,
        k: K,
    )
        requires
            forall|i: int| 0 <= i < xs.len() ==> key_fn(#[trigger] xs[i]) != k,
        ensures
            seq_filter_by_key(xs, key_fn, k).len() == 0,
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            assert forall|i: int| 0 <= i < init.len() implies key_fn(#[trigger] init[i]) != k by {
                assert(init[i] == xs[i]);
            }
            lemma_filter_empty_when_key_absent(init, key_fn, k);
            assert(xs.last() == xs[xs.len() - 1]);
        }
    }

    /// Theorem 53 (Cross-Group Search Isolation, Zero Existence Oracle, Fail-Closed Dangling
    /// Target Filtering & Bounded Query Safety):
    /// 1. Invalid/unbounded queries (raw bytes > 1024, len > 200, tokens > 10, limit outside 1..=100,
    ///    inverted price range, or unpriced+range contradiction) always fail with `InvalidQuery`.
    /// 2. Filtering by an unauthorized existing group produces the EXACT same error as filtering
    ///    by a non-existent group (`Err(GroupNotFoundOrForbidden)` — zero existence oracle).
    /// 3. Every returned item belongs to an authorized circle where `viewer` is a member;
    ///    non-member and missing groups are excluded from `facets.by_group` (`!contains_key`);
    ///    dangling presents project to `None` AND never appear in `resp.all_matches`.
    pub proof fn theorem_53_cross_group_isolation_dangling_filter_and_bounded_query(
        s: SystemState,
        viewer: UserId,
        q: SearchQuery,
        candidates: Seq<SearchItemId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
        g_unauth: GroupId,
        g_missing: GroupId,
        p_dangling: PresentId,
    )
        requires
            s.groups.contains_key(g_unauth) && !s.groups[g_unauth].members.contains(viewer),
            !s.groups.contains_key(g_missing),
        ensures
            !search_query_valid(q) ==> execute_search(s, viewer, q, candidates, scoring, rank_fn)
                == Err(SearchError::InvalidQuery),
            search_query_valid(q) ==> (
                execute_search(
                    s,
                    viewer,
                    SearchQuery { group_filter: Some(g_unauth), ..q },
                    candidates,
                    scoring,
                    rank_fn,
                ) == Err(SearchError::GroupNotFoundOrForbidden)
                && execute_search(
                    s,
                    viewer,
                    SearchQuery { group_filter: Some(g_missing), ..q },
                    candidates,
                    scoring,
                    rank_fn,
                ) == Err(SearchError::GroupNotFoundOrForbidden)
            ),
            (s.presents.contains_key(p_dangling) && !present_target_valid_in_group(s, s.presents[p_dangling])) ==>
                project_base_item(
                    s,
                    viewer,
                    q.query_len,
                    SearchItemId::PresentItem(p_dangling),
                    scoring,
                    rank_fn,
                ).is_none(),
            match execute_search(s, viewer, q, candidates, scoring, rank_fn) {
                Ok(resp) => {
                    q.raw_query_bytes <= SEARCH_MAX_RAW_QUERY_BYTES as nat
                        && q.query_len <= SEARCH_MAX_QUERY_LEN as nat
                        && q.token_count <= SEARCH_MAX_TOKENS as nat
                        && q.limit >= 1
                        && q.limit <= SEARCH_MAX_LIMIT as nat
                        && resp.results.len() <= q.limit
                        && resp.results.len() <= SEARCH_MAX_LIMIT as nat
                        && !resp.facets.by_group.contains_key(g_unauth)
                        && !resp.facets.by_group.contains_key(g_missing)
                        && seq_filter_by_key(resp.all_matches, |r: SearchResultItem| r.group_id, g_unauth).len() == 0
                        && seq_filter_by_key(resp.all_matches, |r: SearchResultItem| r.group_id, g_missing).len() == 0
                        && forall|i: int| 0 <= i < resp.all_matches.len() ==> {
                            let r = #[trigger] resp.all_matches[i];
                            s.groups.contains_key(r.group_id)
                                && s.groups[r.group_id].members.contains(viewer)
                                && ((s.presents.contains_key(p_dangling) && !present_target_valid_in_group(s, s.presents[p_dangling]))
                                    ==> r.item_id != SearchItemId::PresentItem(p_dangling))
                                && (match r.item_id {
                                    SearchItemId::PresentItem(pid) =>
                                        s.presents.contains_key(pid)
                                            && present_target_valid_in_group(s, s.presents[pid]),
                                    _ => true,
                                })
                        }
                }
                Err(_) => true,
            },
    {
        lemma_collect_base_invariants(s, viewer, q.query_len, candidates, scoring, rank_fn);
        let auth_and_valid = |r: SearchResultItem|
            s.groups.contains_key(r.group_id)
                && s.groups[r.group_id].members.contains(viewer)
                && (match r.item_id {
                    SearchItemId::PresentItem(pid) =>
                        s.presents.contains_key(pid)
                            && present_target_valid_in_group(s, s.presents[pid]),
                    _ => true,
                });
        let base = collect_base_matches(s, viewer, q.query_len, candidates, scoring, rank_fn);
        let matched = seq_filter_pred(base, |r: SearchResultItem| passes_all_facets(q, r));
        lemma_seq_filter_pred_preserves_forall(base, |r: SearchResultItem| passes_all_facets(q, r), auth_and_valid);
        lemma_sort_preserves_forall(matched, auth_and_valid);
        let sorted = sort_search_results(matched);
        assert forall|i: int| 0 <= i < sorted.len() implies sorted[i].group_id != g_unauth && sorted[i].group_id != g_missing by {
            assert(auth_and_valid(sorted[i]));
        }
        lemma_filter_empty_when_key_absent(sorted, |r: SearchResultItem| r.group_id, g_unauth);
        lemma_filter_empty_when_key_absent(sorted, |r: SearchResultItem| r.group_id, g_missing);
    }

    // --- Theorem 54: Generic Exact Partition & Disjunctive Facet Count Conservation ---

    pub open spec fn no_dup_seq<K>(keys: Seq<K>) -> bool {
        forall|i: int, j: int|
            0 <= i < keys.len() && 0 <= j < keys.len() && i != j ==> keys[i] != keys[j]
    }

    pub open spec fn sum_bucket_lens<A, K>(
        xs: Seq<A>,
        key_fn: spec_fn(A) -> K,
        keys: Seq<K>,
    ) -> nat
        decreases keys.len(),
    {
        if keys.len() == 0 {
            0
        } else {
            sum_bucket_lens(xs, key_fn, keys.drop_last())
                + seq_filter_by_key(xs, key_fn, keys.last()).len()
        }
    }

    proof fn lemma_sum_bucket_lens_push<A, K>(
        xs: Seq<A>,
        x: A,
        key_fn: spec_fn(A) -> K,
        keys: Seq<K>,
    )
        requires
            no_dup_seq(keys),
        ensures
            sum_bucket_lens(xs.push(x), key_fn, keys)
                == sum_bucket_lens(xs, key_fn, keys)
                    + (if keys.contains(key_fn(x)) { 1nat } else { 0nat }),
        decreases keys.len(),
    {
        if keys.len() == 0 {
        } else {
            let init_keys = keys.drop_last();
            let last_k = keys.last();
            assert(no_dup_seq(init_keys)) by {
                assert forall|i: int, j: int|
                    0 <= i < init_keys.len() && 0 <= j < init_keys.len() && i != j
                implies init_keys[i] != init_keys[j] by {
                    assert(init_keys[i] == keys[i]);
                    assert(init_keys[j] == keys[j]);
                }
            }
            lemma_sum_bucket_lens_push(xs, x, key_fn, init_keys);
            assert(xs.push(x).drop_last() =~= xs);
            assert(xs.push(x).last() == x);
            assert(!init_keys.contains(last_k)) by {
                if init_keys.contains(last_k) {
                    let idx = choose|i: int| 0 <= i < init_keys.len() && init_keys[i] == last_k;
                    assert(keys[idx] == keys[keys.len() - 1]);
                }
            }
            assert(keys.contains(key_fn(x)) <==> (init_keys.contains(key_fn(x)) || key_fn(x) == last_k)) by {
                if keys.contains(key_fn(x)) {
                    let idx = choose|i: int| 0 <= i < keys.len() && keys[i] == key_fn(x);
                    if idx < init_keys.len() {
                        assert(init_keys[idx] == key_fn(x));
                    } else {
                        assert(idx == keys.len() - 1);
                    }
                }
                if init_keys.contains(key_fn(x)) {
                    let idx = choose|i: int| 0 <= i < init_keys.len() && init_keys[i] == key_fn(x);
                    assert(keys[idx] == key_fn(x));
                }
                if key_fn(x) == last_k {
                    assert(keys[keys.len() - 1] == key_fn(x));
                }
            }
        }
    }

    proof fn lemma_filter_membership<A, K>(xs: Seq<A>, key_fn: spec_fn(A) -> K, k: K)
        ensures
            forall|j: int|
                0 <= j < seq_filter_by_key(xs, key_fn, k).len() ==> {
                    let b = #[trigger] seq_filter_by_key(xs, key_fn, k)[j];
                    xs.contains(b) && key_fn(b) == k
                },
            forall|i: int|
                0 <= i < xs.len() && key_fn(#[trigger] xs[i]) == k
                    ==> seq_filter_by_key(xs, key_fn, k).contains(xs[i]),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            lemma_filter_membership(init, key_fn, k);
            let sub = seq_filter_by_key(init, key_fn, k);
            let res = seq_filter_by_key(xs, key_fn, k);
            assert forall|j: int| 0 <= j < res.len() implies xs.contains(#[trigger] res[j]) && key_fn(res[j]) == k by {
                if j < sub.len() {
                    assert(res[j] == sub[j]);
                    let idx = choose|m: int| 0 <= m < init.len() && init[m] == sub[j];
                    assert(xs[idx] == sub[j]);
                } else {
                    assert(res[j] == xs.last());
                    assert(xs[xs.len() - 1] == xs.last());
                }
            }
            assert forall|i: int| 0 <= i < xs.len() && key_fn(#[trigger] xs[i]) == k implies res.contains(xs[i]) by {
                if i < init.len() {
                    assert(init[i] == xs[i]);
                    let idx = choose|m: int| 0 <= m < sub.len() && sub[m] == init[i];
                    assert(res[idx] == xs[i]);
                } else {
                    assert(xs[i] == xs.last());
                    assert(res[res.len() - 1] == xs.last());
                }
            }
        }
    }

    pub proof fn lemma_seq_grouping_partition_soundness<A, K>(
        xs: Seq<A>,
        key_fn: spec_fn(A) -> K,
        keys: Seq<K>,
    )
        requires
            no_dup_seq(keys),
            forall|i: int| 0 <= i < xs.len() ==> keys.contains(key_fn(#[trigger] xs[i])),
        ensures
            // Exact cardinality conservation: sum of all bucket sizes equals xs.len()
            sum_bucket_lens(xs, key_fn, keys) == xs.len(),
            // Zero dropped items: every element lands in its key's bucket
            forall|i: int|
                0 <= i < xs.len()
                    ==> seq_filter_by_key(xs, key_fn, key_fn(#[trigger] xs[i])).contains(xs[i]),
            // Zero fabricated items & pairwise disjoint buckets
            forall|k1: K, k2: K, i: int, j: int|
                k1 != k2
                    && 0 <= i < seq_filter_by_key(xs, key_fn, k1).len()
                    && 0 <= j < seq_filter_by_key(xs, key_fn, k2).len()
                    ==> #[trigger] seq_filter_by_key(xs, key_fn, k1)[i]
                        != #[trigger] seq_filter_by_key(xs, key_fn, k2)[j],
        decreases xs.len(),
    {
        if xs.len() == 0 {
            assert(xs =~= Seq::<A>::empty());
            lemma_sum_bucket_lens_empty(key_fn, keys);
        } else {
            let init = xs.drop_last();
            let last = xs.last();
            assert(init.push(last) =~= xs);
            assert forall|i: int| 0 <= i < init.len() implies keys.contains(key_fn(#[trigger] init[i])) by {
                assert(0 <= i < xs.len());
                assert(init[i] == xs[i]);
            }
            lemma_seq_grouping_partition_soundness(init, key_fn, keys);
            assert(xs[xs.len() - 1] == last);
            assert(keys.contains(key_fn(xs[xs.len() - 1])));
            assert(keys.contains(key_fn(last)));
            lemma_sum_bucket_lens_push(init, last, key_fn, keys);
            assert(init.push(last) == xs);
            assert(sum_bucket_lens(xs, key_fn, keys) == sum_bucket_lens(init.push(last), key_fn, keys));
        }
        assert forall|i: int|
            0 <= i < xs.len()
        implies seq_filter_by_key(xs, key_fn, key_fn(#[trigger] xs[i])).contains(xs[i]) by {
            lemma_filter_membership(xs, key_fn, key_fn(xs[i]));
        }
        assert forall|k1: K, k2: K, i: int, j: int|
            k1 != k2
                && 0 <= i < seq_filter_by_key(xs, key_fn, k1).len()
                && 0 <= j < seq_filter_by_key(xs, key_fn, k2).len()
        implies #[trigger] seq_filter_by_key(xs, key_fn, k1)[i]
            != #[trigger] seq_filter_by_key(xs, key_fn, k2)[j] by {
            lemma_filter_membership(xs, key_fn, k1);
            lemma_filter_membership(xs, key_fn, k2);
        }
    }

    proof fn lemma_sum_bucket_lens_empty<A, K>(key_fn: spec_fn(A) -> K, keys: Seq<K>)
        ensures
            sum_bucket_lens(Seq::<A>::empty(), key_fn, keys) == 0,
        decreases keys.len(),
    {
        if keys.len() > 0 {
            lemma_sum_bucket_lens_empty(key_fn, keys.drop_last());
        }
    }

    proof fn lemma_non_recipient_wishes_len_matches_entity_counts(xs: Seq<SearchResultItem>)
        requires
            forall|i: int| 0 <= i < xs.len() ==> (
                (#[trigger] xs[i]).claim_status.is_some()
                    <==> (xs[i].entity_kind == SearchEntityKind::OtherWish
                        || xs[i].entity_kind == SearchEntityKind::Buying)
            ),
        ensures
            seq_non_recipient_wishes(xs).len()
                == seq_filter_by_key(xs, |r: SearchResultItem| r.entity_kind, SearchEntityKind::OtherWish).len()
                    + seq_filter_by_key(xs, |r: SearchResultItem| r.entity_kind, SearchEntityKind::Buying).len(),
            forall|i: int| 0 <= i < seq_non_recipient_wishes(xs).len()
                ==> (#[trigger] seq_non_recipient_wishes(xs)[i]).claim_status.is_some(),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            let init = xs.drop_last();
            assert forall|i: int| 0 <= i < init.len() implies (
                (#[trigger] init[i]).claim_status.is_some()
                    <==> (init[i].entity_kind == SearchEntityKind::OtherWish
                        || init[i].entity_kind == SearchEntityKind::Buying)
            ) by {
                assert(init[i] == xs[i]);
            }
            lemma_non_recipient_wishes_len_matches_entity_counts(init);
            assert(xs.last() == xs[xs.len() - 1]);
        }
    }

    proof fn lemma_wish_items_len_matches_entity_counts(xs: Seq<SearchResultItem>)
        ensures
            seq_wish_items(xs).len()
                == seq_filter_by_key(xs, |r: SearchResultItem| r.entity_kind, SearchEntityKind::MyWish).len()
                    + seq_filter_by_key(xs, |r: SearchResultItem| r.entity_kind, SearchEntityKind::OtherWish).len()
                    + seq_filter_by_key(xs, |r: SearchResultItem| r.entity_kind, SearchEntityKind::Buying).len(),
        decreases xs.len(),
    {
        if xs.len() > 0 {
            lemma_wish_items_len_matches_entity_counts(xs.drop_last());
        }
    }

    /// Theorem 54 (Disjunctive Facet Count Conservation & Grouping Partition Soundness):
    /// 1. `sum(facets.by_entity)` equals `pool_for_entity_facet(base, q).len()`, and collapses
    ///    to `resp.total_matches` whenever `q.entity_filter.is_empty()`.
    /// 2. `sum(facets.by_group)` across duplicate-free authorized groups equals
    ///    `pool_for_group_facet(base, q).len()`, and collapses to `resp.total_matches` whenever
    ///    `q.group_filter.is_none()`.
    /// 3. `sum(facets.by_status)` across all 4 statuses equals `pool_for_status_facet(base, q).len()`
    ///    (strictly `OtherWish + Buying` in the status pool — excluding Surprise-Shielded `MyWish`!).
    /// 4. `sum(facets.price_buckets)` across all 5 price buckets equals `pool_for_price_facet(base, q).len()`
    ///    (strictly `MyWish + OtherWish + Buying` in the price pool!).
    /// 5. Grouping `resp.results` by entity or group forms an exact disjoint, zero-drop partition.
    pub proof fn theorem_54_facet_count_conservation_and_grouping_partition(
        s: SystemState,
        viewer: UserId,
        q: SearchQuery,
        candidates: Seq<SearchItemId>,
        member_groups: Seq<GroupId>,
        scoring: SearchScoringModel,
        rank_fn: spec_fn(SearchItemId) -> nat,
    )
        requires
            no_dup_seq(member_groups),
            forall|gid: GroupId|
                s.groups.contains_key(gid) && s.groups[gid].members.contains(viewer)
                    ==> member_groups.contains(gid),
        ensures
            match execute_search(s, viewer, q, candidates, scoring, rank_fn) {
                Ok(resp) => {
                    let base = collect_base_matches(s, viewer, q.query_len, candidates, scoring, rank_fn);
                    let p_entity = pool_for_entity_facet(base, q);
                    let p_group = pool_for_group_facet(base, q);
                    let p_status = pool_for_status_facet(base, q);
                    let p_price = pool_for_price_facet(base, q);
                    let f = resp.facets;
                    let entity_sum = f.by_entity[SearchEntityKind::MyWish]
                        + f.by_entity[SearchEntityKind::OtherWish]
                        + f.by_entity[SearchEntityKind::Buying]
                        + f.by_entity[SearchEntityKind::Person]
                        + f.by_entity[SearchEntityKind::Subgroup]
                        + f.by_entity[SearchEntityKind::Group];
                    let status_sum = f.by_status[SearchClaimStatus::Available]
                        + f.by_status[SearchClaimStatus::ClaimedByMe]
                        + f.by_status[SearchClaimStatus::ClaimedByOther]
                        + f.by_status[SearchClaimStatus::Purchased];
                    let price_sum = f.price_buckets[SearchPriceBucket::Under25]
                        + f.price_buckets[SearchPriceBucket::From25To50]
                        + f.price_buckets[SearchPriceBucket::From50To100]
                        + f.price_buckets[SearchPriceBucket::Over100]
                        + f.price_buckets[SearchPriceBucket::Unpriced];
                    // 1. Disjunctive entity facet conservation + unset collapse
                    entity_sum == p_entity.len()
                    && (q.entity_filter.is_empty() ==> entity_sum == resp.total_matches)
                    // 2. Disjunctive group facet conservation + unset collapse
                    && sum_bucket_lens(p_group, |r: SearchResultItem| r.group_id, member_groups) == p_group.len()
                    && (q.group_filter.is_none() ==> p_group.len() == resp.total_matches)
                    // 3. Disjunctive status facet conservation (strictly non-recipient wishes ONLY)
                    && status_sum == p_status.len()
                    && status_sum
                        == seq_filter_by_key(
                            seq_filter_pred(base, |r: SearchResultItem|
                                passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_price_filter(q, r)
                            ),
                            |r: SearchResultItem| r.entity_kind,
                            SearchEntityKind::OtherWish,
                        ).len()
                        + seq_filter_by_key(
                            seq_filter_pred(base, |r: SearchResultItem|
                                passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_price_filter(q, r)
                            ),
                            |r: SearchResultItem| r.entity_kind,
                            SearchEntityKind::Buying,
                        ).len()
                    // 4. Disjunctive 5-bucket price facet conservation (all wishes in price pool)
                    && price_sum == p_price.len()
                    // 5. Grouping returned results by entity or group preserves exact count
                    && sum_bucket_lens(resp.results, |r: SearchResultItem| r.entity_kind, all_entity_kinds())
                        == resp.results.len()
                    && sum_bucket_lens(resp.results, |r: SearchResultItem| r.group_id, member_groups)
                        == resp.results.len()
                }
                Err(_) => true,
            },
    {
        if let Ok(resp) = execute_search(s, viewer, q, candidates, scoring, rank_fn) {
            lemma_collect_base_invariants(s, viewer, q.query_len, candidates, scoring, rank_fn);
            let base = collect_base_matches(s, viewer, q.query_len, candidates, scoring, rank_fn);
            let inv = |r: SearchResultItem|
                s.groups.contains_key(r.group_id)
                    && s.groups[r.group_id].members.contains(viewer)
                    && (r.claim_status.is_some()
                        <==> (r.entity_kind == SearchEntityKind::OtherWish
                            || r.entity_kind == SearchEntityKind::Buying));

            let matched = seq_filter_pred(base, |r: SearchResultItem| passes_all_facets(q, r));
            lemma_seq_filter_pred_preserves_forall(base, |r: SearchResultItem| passes_all_facets(q, r), inv);
            lemma_sort_preserves_forall(matched, inv);

            let p_entity = pool_for_entity_facet(base, q);
            let p_group = pool_for_group_facet(base, q);
            let status_base = seq_filter_pred(base, |r: SearchResultItem|
                passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_price_filter(q, r)
            );
            let p_status = pool_for_status_facet(base, q);
            let p_price = pool_for_price_facet(base, q);

            lemma_seq_filter_pred_preserves_forall(
                base,
                |r: SearchResultItem| passes_entity_filter(q, r) && passes_status_filter(q, r) && passes_price_filter(q, r),
                inv,
            );
            lemma_seq_filter_pred_preserves_forall(
                base,
                |r: SearchResultItem| passes_entity_filter(q, r) && passes_group_filter(q, r) && passes_price_filter(q, r),
                inv,
            );

            // 1. Entity facet conservation
            let ek = all_entity_kinds();
            assert(no_dup_seq(ek));
            assert forall|i: int| 0 <= i < p_entity.len()
                implies ek.contains(#[trigger] p_entity[i].entity_kind)
            by {
                match p_entity[i].entity_kind {
                    SearchEntityKind::MyWish => assert(ek[0] == SearchEntityKind::MyWish),
                    SearchEntityKind::OtherWish => assert(ek[1] == SearchEntityKind::OtherWish),
                    SearchEntityKind::Buying => assert(ek[2] == SearchEntityKind::Buying),
                    SearchEntityKind::Person => assert(ek[3] == SearchEntityKind::Person),
                    SearchEntityKind::Subgroup => assert(ek[4] == SearchEntityKind::Subgroup),
                    SearchEntityKind::Group => assert(ek[5] == SearchEntityKind::Group),
                }
            }
            let efn = |r: SearchResultItem| r.entity_kind;
            lemma_seq_grouping_partition_soundness(p_entity, efn, ek);
            reveal_with_fuel(sum_bucket_lens, 8);
            assert(ek.to_set().contains(SearchEntityKind::MyWish)) by { assert(ek[0] == SearchEntityKind::MyWish); }
            assert(ek.to_set().contains(SearchEntityKind::OtherWish)) by { assert(ek[1] == SearchEntityKind::OtherWish); }
            assert(ek.to_set().contains(SearchEntityKind::Buying)) by { assert(ek[2] == SearchEntityKind::Buying); }
            assert(ek.to_set().contains(SearchEntityKind::Person)) by { assert(ek[3] == SearchEntityKind::Person); }
            assert(ek.to_set().contains(SearchEntityKind::Subgroup)) by { assert(ek[4] == SearchEntityKind::Subgroup); }
            assert(ek.to_set().contains(SearchEntityKind::Group)) by { assert(ek[5] == SearchEntityKind::Group); }
            assert(ek.drop_last() =~= seq![
                SearchEntityKind::MyWish,
                SearchEntityKind::OtherWish,
                SearchEntityKind::Buying,
                SearchEntityKind::Person,
                SearchEntityKind::Subgroup,
            ]);
            assert(ek.drop_last().drop_last() =~= seq![
                SearchEntityKind::MyWish,
                SearchEntityKind::OtherWish,
                SearchEntityKind::Buying,
                SearchEntityKind::Person,
            ]);
            assert(ek.drop_last().drop_last().drop_last() =~= seq![
                SearchEntityKind::MyWish,
                SearchEntityKind::OtherWish,
                SearchEntityKind::Buying,
            ]);
            assert(ek.drop_last().drop_last().drop_last().drop_last() =~= seq![
                SearchEntityKind::MyWish,
                SearchEntityKind::OtherWish,
            ]);
            assert(ek.drop_last().drop_last().drop_last().drop_last().drop_last() =~= seq![
                SearchEntityKind::MyWish,
            ]);
            assert(ek.drop_last().drop_last().drop_last().drop_last().drop_last().drop_last() =~= Seq::<SearchEntityKind>::empty());
            assert(sum_bucket_lens(p_entity, efn, ek)
                == seq_filter_by_key(p_entity, efn, SearchEntityKind::MyWish).len()
                    + seq_filter_by_key(p_entity, efn, SearchEntityKind::OtherWish).len()
                    + seq_filter_by_key(p_entity, efn, SearchEntityKind::Buying).len()
                    + seq_filter_by_key(p_entity, efn, SearchEntityKind::Person).len()
                    + seq_filter_by_key(p_entity, efn, SearchEntityKind::Subgroup).len()
                    + seq_filter_by_key(p_entity, efn, SearchEntityKind::Group).len());

            if q.entity_filter.is_empty() {
                lemma_seq_filter_pred_ext(
                    base,
                    |r: SearchResultItem| passes_group_filter(q, r) && passes_status_filter(q, r) && passes_price_filter(q, r),
                    |r: SearchResultItem| passes_all_facets(q, r),
                );
            }

            // 2. Group facet conservation
            assert forall|i: int| 0 <= i < p_group.len()
                implies member_groups.contains(#[trigger] p_group[i].group_id)
            by {
                assert(inv(p_group[i]));
            }
            lemma_seq_grouping_partition_soundness(p_group, |r: SearchResultItem| r.group_id, member_groups);
            if q.group_filter.is_none() {
                lemma_seq_filter_pred_ext(
                    base,
                    |r: SearchResultItem| passes_entity_filter(q, r) && passes_status_filter(q, r) && passes_price_filter(q, r),
                    |r: SearchResultItem| passes_all_facets(q, r),
                );
            }

            // 3. Status facet conservation (non-recipient wishes ONLY)
            lemma_non_recipient_wishes_len_matches_entity_counts(status_base);
            let sk = all_claim_statuses();
            assert(no_dup_seq(sk));
            assert forall|i: int| 0 <= i < p_status.len()
                implies sk.contains(#[trigger] p_status[i].claim_status.unwrap())
            by {
                match p_status[i].claim_status.unwrap() {
                    SearchClaimStatus::Available => assert(sk[0] == SearchClaimStatus::Available),
                    SearchClaimStatus::ClaimedByMe => assert(sk[1] == SearchClaimStatus::ClaimedByMe),
                    SearchClaimStatus::ClaimedByOther => assert(sk[2] == SearchClaimStatus::ClaimedByOther),
                    SearchClaimStatus::Purchased => assert(sk[3] == SearchClaimStatus::Purchased),
                }
            }
            let sfn = |r: SearchResultItem| r.claim_status.unwrap();
            lemma_seq_grouping_partition_soundness(p_status, sfn, sk);
            assert(sk.to_set().contains(SearchClaimStatus::Available)) by { assert(sk[0] == SearchClaimStatus::Available); }
            assert(sk.to_set().contains(SearchClaimStatus::ClaimedByMe)) by { assert(sk[1] == SearchClaimStatus::ClaimedByMe); }
            assert(sk.to_set().contains(SearchClaimStatus::ClaimedByOther)) by { assert(sk[2] == SearchClaimStatus::ClaimedByOther); }
            assert(sk.to_set().contains(SearchClaimStatus::Purchased)) by { assert(sk[3] == SearchClaimStatus::Purchased); }
            assert(sk.drop_last() =~= seq![
                SearchClaimStatus::Available,
                SearchClaimStatus::ClaimedByMe,
                SearchClaimStatus::ClaimedByOther,
            ]);
            assert(sk.drop_last().drop_last() =~= seq![
                SearchClaimStatus::Available,
                SearchClaimStatus::ClaimedByMe,
            ]);
            assert(sk.drop_last().drop_last().drop_last() =~= seq![
                SearchClaimStatus::Available,
            ]);
            assert(sk.drop_last().drop_last().drop_last().drop_last() =~= Seq::<SearchClaimStatus>::empty());
            assert(sum_bucket_lens(p_status, sfn, sk)
                == seq_filter_by_key(p_status, sfn, SearchClaimStatus::Available).len()
                    + seq_filter_by_key(p_status, sfn, SearchClaimStatus::ClaimedByMe).len()
                    + seq_filter_by_key(p_status, sfn, SearchClaimStatus::ClaimedByOther).len()
                    + seq_filter_by_key(p_status, sfn, SearchClaimStatus::Purchased).len());

            // 4. 5-bucket price facet conservation
            let pk = all_price_buckets();
            assert(no_dup_seq(pk));
            let pfn = |r: SearchResultItem| classify_price_bucket(r.price_cents);
            assert forall|i: int| 0 <= i < p_price.len()
                implies pk.contains(pfn(#[trigger] p_price[i]))
            by {
                match classify_price_bucket(p_price[i].price_cents) {
                    SearchPriceBucket::Under25 => assert(pk[0] == SearchPriceBucket::Under25),
                    SearchPriceBucket::From25To50 => assert(pk[1] == SearchPriceBucket::From25To50),
                    SearchPriceBucket::From50To100 => assert(pk[2] == SearchPriceBucket::From50To100),
                    SearchPriceBucket::Over100 => assert(pk[3] == SearchPriceBucket::Over100),
                    SearchPriceBucket::Unpriced => assert(pk[4] == SearchPriceBucket::Unpriced),
                }
            }
            lemma_seq_grouping_partition_soundness(p_price, pfn, pk);
            assert(pk.to_set().contains(SearchPriceBucket::Under25)) by { assert(pk[0] == SearchPriceBucket::Under25); }
            assert(pk.to_set().contains(SearchPriceBucket::From25To50)) by { assert(pk[1] == SearchPriceBucket::From25To50); }
            assert(pk.to_set().contains(SearchPriceBucket::From50To100)) by { assert(pk[2] == SearchPriceBucket::From50To100); }
            assert(pk.to_set().contains(SearchPriceBucket::Over100)) by { assert(pk[3] == SearchPriceBucket::Over100); }
            assert(pk.to_set().contains(SearchPriceBucket::Unpriced)) by { assert(pk[4] == SearchPriceBucket::Unpriced); }
            assert(pk.drop_last() =~= seq![
                SearchPriceBucket::Under25,
                SearchPriceBucket::From25To50,
                SearchPriceBucket::From50To100,
                SearchPriceBucket::Over100,
            ]);
            assert(pk.drop_last().drop_last() =~= seq![
                SearchPriceBucket::Under25,
                SearchPriceBucket::From25To50,
                SearchPriceBucket::From50To100,
            ]);
            assert(pk.drop_last().drop_last().drop_last() =~= seq![
                SearchPriceBucket::Under25,
                SearchPriceBucket::From25To50,
            ]);
            assert(pk.drop_last().drop_last().drop_last().drop_last() =~= seq![
                SearchPriceBucket::Under25,
            ]);
            assert(pk.drop_last().drop_last().drop_last().drop_last().drop_last() =~= Seq::<SearchPriceBucket>::empty());
            assert(sum_bucket_lens(p_price, pfn, pk)
                == seq_filter_by_key(p_price, pfn, SearchPriceBucket::Under25).len()
                    + seq_filter_by_key(p_price, pfn, SearchPriceBucket::From25To50).len()
                    + seq_filter_by_key(p_price, pfn, SearchPriceBucket::From50To100).len()
                    + seq_filter_by_key(p_price, pfn, SearchPriceBucket::Over100).len()
                    + seq_filter_by_key(p_price, pfn, SearchPriceBucket::Unpriced).len());

            // 5. Returned results partition soundness
            assert forall|i: int| 0 <= i < resp.results.len()
                implies ek.contains(#[trigger] resp.results[i].entity_kind)
                    && member_groups.contains(resp.results[i].group_id)
            by {
                assert(resp.results[i] == resp.all_matches[i]);
                assert(inv(resp.all_matches[i]));
                match resp.results[i].entity_kind {
                    SearchEntityKind::MyWish => assert(ek[0] == SearchEntityKind::MyWish),
                    SearchEntityKind::OtherWish => assert(ek[1] == SearchEntityKind::OtherWish),
                    SearchEntityKind::Buying => assert(ek[2] == SearchEntityKind::Buying),
                    SearchEntityKind::Person => assert(ek[3] == SearchEntityKind::Person),
                    SearchEntityKind::Subgroup => assert(ek[4] == SearchEntityKind::Subgroup),
                    SearchEntityKind::Group => assert(ek[5] == SearchEntityKind::Group),
                }
            }
            lemma_seq_grouping_partition_soundness(resp.results, efn, ek);
            lemma_seq_grouping_partition_soundness(resp.results, |r: SearchResultItem| r.group_id, member_groups);
        }
    }

    // --- Theorem 55: Formal UI/UX Consistency & Anti-Clutter Progressive Disclosure ---

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub enum ListSurfaceId {
        MyWishlist,
        MySubgroupWishlist,
        OthersWishlists,
        MyBuying,
        BudgetSubgroups,
        Subgroups,
        People,
        StatusMissingActions,
        StatusSubgroups,
        MailActivity,
    }

    pub open spec fn all_list_surfaces() -> Seq<ListSurfaceId> {
        seq![
            ListSurfaceId::MyWishlist,
            ListSurfaceId::MySubgroupWishlist,
            ListSurfaceId::OthersWishlists,
            ListSurfaceId::MyBuying,
            ListSurfaceId::BudgetSubgroups,
            ListSurfaceId::Subgroups,
            ListSurfaceId::People,
            ListSurfaceId::StatusMissingActions,
            ListSurfaceId::StatusSubgroups,
            ListSurfaceId::MailActivity,
        ]
    }

    pub ghost struct ListToolbarSpec {
        pub surface: ListSurfaceId,
        pub total_items: nat,
        pub matched_items: nat,
        pub visible: bool,
        pub has_search_input: bool,
        pub active_filter: bool,
        pub show_reset: bool,
        pub show_empty_recovery: bool,
        pub primary_controls: nat,
        pub control_height_px: nat,
        pub pad_block_px: nat,
        pub inner_border_block_px: nat,
        pub outer_border_block_px: nat,
        pub gap_px: nat,
        pub height_px: nat,
    }

    /// Canonical toolbar geometry modeling BOTH nested CSS vertical borders + `--space-1` (4px) block padding:
    /// - Standard mode: `44px` input + `2px` `.list-toolbar__search` border + `2*4px` primary pad + `2px` outer border = `56px <= 64px`.
    /// - High-Contrast AAA mode: `44px` input + `4px` `.list-toolbar__search` border + `2*4px` primary pad + `4px` outer border = `60px <= 64px`.
    pub open spec fn normalize_list_toolbar(
        surface: ListSurfaceId,
        total_items: nat,
        matched_items: nat,
        raw_active_filter: bool,
        primary_controls: nat,
        control_height_px: nat,
        inner_border_block_px: nat,
        outer_border_block_px: nat,
    ) -> ListToolbarSpec {
        let pad_block_px = 4nat; // --space-1 (4pt grid)
        let gap_px = 8nat;       // --space-2 (8pt grid)
        if total_items < LIST_TOOLBAR_MIN_ITEMS as nat {
            ListToolbarSpec {
                surface,
                total_items,
                matched_items: total_items,
                visible: false,
                has_search_input: false,
                active_filter: false,
                show_reset: false,
                show_empty_recovery: false,
                primary_controls: 0,
                control_height_px: 0,
                pad_block_px,
                inner_border_block_px: 0,
                outer_border_block_px: 0,
                gap_px,
                height_px: 0,
            }
        } else {
            let eff_matched = if matched_items <= total_items { matched_items } else { total_items };
            ListToolbarSpec {
                surface,
                total_items,
                matched_items: eff_matched,
                visible: true,
                has_search_input: true,
                active_filter: raw_active_filter,
                show_reset: raw_active_filter,
                show_empty_recovery: raw_active_filter && eff_matched == 0,
                primary_controls,
                control_height_px,
                pad_block_px,
                inner_border_block_px,
                outer_border_block_px,
                gap_px,
                height_px: control_height_px + 2 * pad_block_px + inner_border_block_px + outer_border_block_px,
            }
        }
    }

    /// Theorem 55 (Formal UI/UX Consistency, Progressive Disclosure & Single-Row Header Budget):
    /// 1. All 10 canonical list surfaces obey strict zero-clutter progressive disclosure:
    ///    `total_items < 3 ==> !visible && !active_filter && !show_reset && !show_empty_recovery`.
    /// 2. Any two surfaces with `total_items >= 3` share identical canonical anatomy
    ///    (`1..=4` primary controls, Fitts `>= 44px`, 4pt/8pt aligned padding/gap, exact dual-border
    ///    CSS box-model height `<= 64px` across both Standard `56px` and HC AAA `60px`,
    ///    cross-surface variance `<= 4px`, active-reset & empty-match recovery).
    /// 3. Adding the compact 44px Global Search trigger to `.app-header__inner` preserves
    ///    Theorem 44 single-row containment, pairwise disjointness, and zero overflow down to `1024px`.
    pub proof fn theorem_55_ux_consistency_progressive_disclosure_and_header_budget(
        s1: ListSurfaceId,
        s2: ListSurfaceId,
        total1: nat,
        total2: nat,
        matched1: nat,
        matched2: nat,
        active1: bool,
        active2: bool,
        controls1: nat,
        controls2: nat,
        ctrl_h1: nat,
        ctrl_h2: nat,
        inner_b1: nat,
        outer_b1: nat,
        inner_b2: nat,
        outer_b2: nat,
        viewport_w: nat,
        container_w: nat,
        container_h: nat,
        slot_ws: Seq<nat>,
        slot_hs: Seq<nat>,
        gap: nat,
        pad_inline: nat,
        search_slot_idx: int,
    )
        requires
            1 <= controls1 && controls1 <= MAX_TOOLBAR_PRIMARY_CONTROLS as nat,
            1 <= controls2 && controls2 <= MAX_TOOLBAR_PRIMARY_CONTROLS as nat,
            ctrl_h1 == 44 && ctrl_h2 == 44,
            (inner_b1 == 2 && outer_b1 == 2) || (inner_b1 == 4 && outer_b1 == 4),
            (inner_b2 == 2 && outer_b2 == 2) || (inner_b2 == 4 && outer_b2 == 4),
            // Theorem 44 single-row desktop header preconditions WITH compact 44px Global Search trigger
            viewport_w >= DESKTOP_SINGLE_ROW_MIN_W as nat,
            container_w <= viewport_w,
            container_h <= DESKTOP_HEADER_MAX_HEIGHT_PX as nat,
            slot_ws.len() == slot_hs.len(),
            0 <= search_slot_idx && search_slot_idx < slot_ws.len(),
            flex_row_required_width(slot_ws, gap, pad_inline) <= container_w,
            forall|i: int|
                0 <= i < slot_ws.len() ==> slot_ws[i] >= FITTS_MIN_TARGET_PX as nat
                    && slot_hs[i] >= FITTS_MIN_TARGET_PX as nat
                    && slot_hs[i] <= container_h,
        ensures
            all_list_surfaces().len() == UNIVERSAL_LIST_SURFACE_COUNT as nat,
            // 1. Progressive disclosure zero-clutter bound
            total1 < LIST_TOOLBAR_MIN_ITEMS as nat ==> {
                let tb = normalize_list_toolbar(s1, total1, matched1, active1, controls1, ctrl_h1, inner_b1, outer_b1);
                !tb.visible && !tb.active_filter && !tb.show_reset && !tb.show_empty_recovery
                    && tb.matched_items == total1
            },
            // 2. Canonical cross-surface visual & structural equivalence when visible
            (total1 >= LIST_TOOLBAR_MIN_ITEMS as nat && total2 >= LIST_TOOLBAR_MIN_ITEMS as nat) ==> {
                let tb1 = normalize_list_toolbar(s1, total1, matched1, active1, controls1, ctrl_h1, inner_b1, outer_b1);
                let tb2 = normalize_list_toolbar(s2, total2, matched2, active2, controls2, ctrl_h2, inner_b2, outer_b2);
                tb1.visible && tb2.visible
                    && tb1.has_search_input && tb2.has_search_input
                    && tb1.primary_controls <= MAX_TOOLBAR_PRIMARY_CONTROLS as nat
                    && tb2.primary_controls <= MAX_TOOLBAR_PRIMARY_CONTROLS as nat
                    && tb1.height_px <= TOOLBAR_MAX_HEIGHT_PX as nat
                    && tb2.height_px <= TOOLBAR_MAX_HEIGHT_PX as nat
                    && (tb1.height_px <= tb2.height_px + TOOLBAR_HEIGHT_VARIANCE_MAX_PX as nat)
                    && (tb2.height_px <= tb1.height_px + TOOLBAR_HEIGHT_VARIANCE_MAX_PX as nat)
                    && aligned_4pt(tb1.pad_block_px) && aligned_8pt(tb1.gap_px)
                    && aligned_4pt(tb2.pad_block_px) && aligned_8pt(tb2.gap_px)
                    && tb1.control_height_px >= FITTS_MIN_TARGET_PX as nat
                    && tb2.control_height_px >= FITTS_MIN_TARGET_PX as nat
                    && (tb1.show_reset <==> tb1.active_filter)
                    && (tb1.show_empty_recovery <==> (tb1.active_filter && tb1.matched_items == 0))
            },
            // 3. Global Search trigger in desktop header preserves Theorem 44 single-row invariants
            {
                let header = Rect { x: 0, y: 0, w: container_w, h: container_h };
                let search_rect = flex_row_rect(
                    0,
                    0,
                    pad_inline,
                    gap,
                    slot_ws,
                    slot_hs,
                    search_slot_idx,
                );
                rect_contained_in(search_rect, header)
                    && meets_fitts_target(search_rect)
                    && container_h <= DESKTOP_HEADER_MAX_HEIGHT_PX as nat
                    && forall|i: int, j: int|
                        0 <= i < j && j < slot_ws.len() ==> rects_disjoint(
                            flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, i),
                            flex_row_rect(0, 0, pad_inline, gap, slot_ws, slot_hs, j),
                        )
            },
    {
        lemma_desktop_header_single_row_invariants(
            viewport_w,
            container_w,
            container_h,
            pad_inline,
            gap,
            slot_ws,
            slot_hs,
        );
    }

    // --- Theorem 56: XSS-Safe Highlight Merging & Partitioning, RTL Symmetry & WCAG AA/AAA ---

    pub enum HighlightSpan {
        Plain(Seq<u32>),
        Mark(Seq<u32>),
    }

    pub open spec fn valid_highlight_ranges(
        text_len: nat,
        ranges: Seq<(nat, nat)>,
        cursor: nat,
    ) -> bool
        decreases ranges.len(),
    {
        if ranges.len() == 0 {
            cursor <= text_len
        } else {
            let (a, b) = ranges[0];
            cursor <= a && a < b && b <= text_len
                && valid_highlight_ranges(text_len, ranges.subrange(1, ranges.len() as int), b)
        }
    }

    pub open spec fn sorted_raw_ranges(text_len: nat, raw: Seq<(nat, nat)>, min_start: nat) -> bool
        decreases raw.len(),
    {
        if raw.len() == 0 {
            true
        } else {
            let (a, b) = raw[0];
            min_start <= a && a < b && b <= text_len
                && sorted_raw_ranges(text_len, raw.subrange(1, raw.len() as int), a)
        }
    }

    /// Merges sorted, possibly overlapping or adjacent raw highlight intervals `[a, b)`
    /// (models `computeHighlightRanges` interval coalescence in `static/js/list_tools.js`).
    pub open spec fn merge_ranges_acc(
        cur_start: nat,
        cur_end: nat,
        rest: Seq<(nat, nat)>,
    ) -> Seq<(nat, nat)>
        decreases rest.len(),
    {
        if rest.len() == 0 {
            seq![(cur_start, cur_end)]
        } else {
            let (a, b) = rest[0];
            let tail = rest.subrange(1, rest.len() as int);
            if a <= cur_end {
                let next_end = if b > cur_end { b } else { cur_end };
                merge_ranges_acc(cur_start, next_end, tail)
            } else {
                seq![(cur_start, cur_end)] + merge_ranges_acc(a, b, tail)
            }
        }
    }

    pub open spec fn merge_highlight_ranges(raw: Seq<(nat, nat)>) -> Seq<(nat, nat)> {
        if raw.len() == 0 {
            Seq::empty()
        } else {
            merge_ranges_acc(raw[0].0, raw[0].1, raw.subrange(1, raw.len() as int))
        }
    }

    proof fn lemma_merge_ranges_acc_valid(
        text_len: nat,
        cur_start: nat,
        cur_end: nat,
        rest: Seq<(nat, nat)>,
        cursor: nat,
    )
        requires
            cursor <= cur_start && cur_start < cur_end && cur_end <= text_len,
            sorted_raw_ranges(text_len, rest, cur_start),
        ensures
            valid_highlight_ranges(text_len, merge_ranges_acc(cur_start, cur_end, rest), cursor),
            merge_ranges_acc(cur_start, cur_end, rest).len() <= rest.len() + 1,
        decreases rest.len(),
    {
        reveal_with_fuel(valid_highlight_ranges, 2);
        if rest.len() == 0 {
            let res = seq![(cur_start, cur_end)];
            assert(res[0] == (cur_start, cur_end));
            assert(res.subrange(1, 1) =~= Seq::empty());
            assert(valid_highlight_ranges(text_len, res.subrange(1, 1), cur_end));
        } else {
            let (a, b) = rest[0];
            let tail = rest.subrange(1, rest.len() as int);
            if a <= cur_end {
                let next_end = if b > cur_end { b } else { cur_end };
                assert(sorted_raw_ranges(text_len, tail, cur_start)) by {
                    lemma_sorted_raw_weaken(text_len, tail, a, cur_start);
                }
                lemma_merge_ranges_acc_valid(text_len, cur_start, next_end, tail, cursor);
            } else {
                lemma_merge_ranges_acc_valid(text_len, a, b, tail, cur_end);
                let sub = merge_ranges_acc(a, b, tail);
                let res = seq![(cur_start, cur_end)] + sub;
                assert(res[0] == (cur_start, cur_end));
                assert(res.subrange(1, res.len() as int) =~= sub);
            }
        }
    }

    proof fn lemma_sorted_raw_weaken(
        text_len: nat,
        raw: Seq<(nat, nat)>,
        lo_high: nat,
        lo_low: nat,
    )
        requires
            lo_low <= lo_high,
            sorted_raw_ranges(text_len, raw, lo_high),
        ensures
            sorted_raw_ranges(text_len, raw, lo_low),
        decreases raw.len(),
    {
        if raw.len() > 0 {
            // Immediate from transitivity on raw[0].0; tail keeps raw[0].0
        }
    }

    pub proof fn lemma_merge_ranges_valid(text_len: nat, raw: Seq<(nat, nat)>)
        requires
            sorted_raw_ranges(text_len, raw, 0),
        ensures
            valid_highlight_ranges(text_len, merge_highlight_ranges(raw), 0),
            merge_highlight_ranges(raw).len() <= raw.len(),
    {
        if raw.len() > 0 {
            lemma_merge_ranges_acc_valid(text_len, raw[0].0, raw[0].1, raw.subrange(1, raw.len() as int), 0);
        }
    }

    pub open spec fn build_highlight_spans(
        text: Seq<u32>,
        ranges: Seq<(nat, nat)>,
        cursor: nat,
    ) -> Seq<HighlightSpan>
        decreases ranges.len(),
    {
        if ranges.len() == 0 {
            if cursor < text.len() {
                seq![HighlightSpan::Plain(text.subrange(cursor as int, text.len() as int))]
            } else {
                Seq::empty()
            }
        } else {
            let (a, b) = ranges[0];
            let prefix = if cursor < a {
                seq![HighlightSpan::Plain(text.subrange(cursor as int, a as int))]
            } else {
                Seq::empty()
            };
            let mark = seq![HighlightSpan::Mark(text.subrange(a as int, b as int))];
            prefix + mark + build_highlight_spans(text, ranges.subrange(1, ranges.len() as int), b)
        }
    }

    pub open spec fn span_text(sp: HighlightSpan) -> Seq<u32> {
        match sp {
            HighlightSpan::Plain(s) => s,
            HighlightSpan::Mark(s) => s,
        }
    }

    pub open spec fn concat_highlight_spans(spans: Seq<HighlightSpan>) -> Seq<u32>
        decreases spans.len(),
    {
        if spans.len() == 0 {
            Seq::empty()
        } else {
            span_text(spans[0]) + concat_highlight_spans(spans.subrange(1, spans.len() as int))
        }
    }

    proof fn lemma_concat_highlight_append(a: Seq<HighlightSpan>, b: Seq<HighlightSpan>)
        ensures
            concat_highlight_spans(a + b) =~= concat_highlight_spans(a) + concat_highlight_spans(b),
        decreases a.len(),
    {
        if a.len() == 0 {
            assert(a + b =~= b);
        } else {
            let tail = a.subrange(1, a.len() as int);
            assert((a + b)[0] == a[0]);
            assert((a + b).subrange(1, (a + b).len() as int) =~= tail + b);
            lemma_concat_highlight_append(tail, b);
        }
    }

    proof fn lemma_build_highlight_spans_conservation(
        text: Seq<u32>,
        ranges: Seq<(nat, nat)>,
        cursor: nat,
    )
        requires
            valid_highlight_ranges(text.len(), ranges, cursor),
        ensures
            concat_highlight_spans(build_highlight_spans(text, ranges, cursor))
                =~= text.subrange(cursor as int, text.len() as int),
            build_highlight_spans(text, ranges, cursor).len() <= 2 * ranges.len() + 1,
        decreases ranges.len(),
    {
        reveal_with_fuel(concat_highlight_spans, 2);
        if ranges.len() == 0 {
            if cursor < text.len() {
                let sp = HighlightSpan::Plain(text.subrange(cursor as int, text.len() as int));
                assert(seq![sp].subrange(1, 1) =~= Seq::empty());
            } else {
                assert(text.subrange(cursor as int, text.len() as int) =~= Seq::empty());
            }
        } else {
            let (a, b) = ranges[0];
            let rest_ranges = ranges.subrange(1, ranges.len() as int);
            lemma_build_highlight_spans_conservation(text, rest_ranges, b);
            let prefix = if cursor < a {
                seq![HighlightSpan::Plain(text.subrange(cursor as int, a as int))]
            } else {
                Seq::empty()
            };
            let mark = seq![HighlightSpan::Mark(text.subrange(a as int, b as int))];
            let rest_spans = build_highlight_spans(text, rest_ranges, b);
            lemma_concat_highlight_append(prefix + mark, rest_spans);
            lemma_concat_highlight_append(prefix, mark);
            assert(mark.subrange(1, 1) =~= Seq::empty());
            assert(concat_highlight_spans(mark) =~= text.subrange(a as int, b as int));
            if cursor < a {
                assert(prefix.subrange(1, 1) =~= Seq::empty());
                assert(concat_highlight_spans(prefix) =~= text.subrange(cursor as int, a as int));
                assert(text.subrange(cursor as int, a as int) + text.subrange(a as int, b as int)
                    + text.subrange(b as int, text.len() as int)
                    =~= text.subrange(cursor as int, text.len() as int));
            } else {
                assert(concat_highlight_spans(prefix) =~= Seq::empty());
                assert(text.subrange(a as int, b as int) + text.subrange(b as int, text.len() as int)
                    =~= text.subrange(cursor as int, text.len() as int));
            }
        }
    }

    /// Theorem 56 (XSS-Safe Highlight Merging & Conservation, RTL Symmetry, WCAG AA/AAA Contrast
    /// & 6-Locale Key Parity):
    /// 1. Merging arbitrary sorted overlapping raw match spans produces valid disjoint ranges,
    ///    and splitting plain text into DOM text / `<mark>` nodes preserves exact string equality
    ///    (`concat_highlight_spans(build_highlight_spans(text, merged, 0)) =~= text`) with
    ///    bounded DOM node count `<= 2 * raw.len() + 1` and zero HTML parsing.
    /// 2. Toolbar & Search Modal RTL mirroring is an involution preserving containment,
    ///    disjointness, and Fitts `>= 44px` targets.
    /// 3. All search highlight `<mark>`, active row, facet chip, and shield footer token pairs
    ///    satisfy WCAG AA (`>= 4.5:1`) in Standard mode and WCAG AAA (`>= 7.0:1`) in High-Contrast.
    /// 4. Every `search.*` and `list_tools.*` i18n key enjoys 100% 6-locale parity.
    pub proof fn theorem_56_search_a11y_rtl_symmetry_and_xss_safe_highlighting(
        text: Seq<u32>,
        raw_ranges: Seq<(nat, nat)>,
        a: Rect,
        b: Rect,
        cx: int,
        cw: nat,
        cy: int,
        ch: nat,
        c: I18nCatalog,
        k: KeyId,
        l: Locale,
    )
        requires
            sorted_raw_ranges(text.len(), raw_ranges, 0),
            rect_contained_in(a, Rect { x: cx, y: cy, w: cw, h: ch }),
            rect_contained_in(b, Rect { x: cx, y: cy, w: cw, h: ch }),
            rect_right(a) <= b.x,
            meets_fitts_target(a) && meets_fitts_target(b),
            wf_i18n_catalog(c),
            required_keys(c).contains(k),
        ensures
            // 1. Overlapping range merge + exact text conservation & bounded DOM span count
            valid_highlight_ranges(text.len(), merge_highlight_ranges(raw_ranges), 0),
            concat_highlight_spans(build_highlight_spans(text, merge_highlight_ranges(raw_ranges), 0)) =~= text,
            build_highlight_spans(text, merge_highlight_ranges(raw_ranges), 0).len() <= 2 * raw_ranges.len() + 1,
            // 2. RTL mirroring involution & layout preservation
            mirror_rect_rtl(mirror_rect_rtl(a, cx, cw), cx, cw) == a,
            rects_disjoint(mirror_rect_rtl(a, cx, cw), mirror_rect_rtl(b, cx, cw)),
            rect_right(mirror_rect_rtl(b, cx, cw)) <= mirror_rect_rtl(a, cx, cw).x,
            meets_fitts_target(mirror_rect_rtl(a, cx, cw)),
            // 3. WCAG AA (Standard) & AAA (High-Contrast) contrast soundness for all search tokens
            //    Trust boundary: `sorted_raw_ranges` models validated UTF-16 code-unit intervals produced
            //    by `computeHighlightRanges` (verified against astral/combining/BiDi inputs in Playwright).
            wcag_contrast_meets(LUM_AMBER as nat, LUM_AMBER_SOFT as nat, 450),
            wcag_contrast_meets(LUM_ACCENT as nat, LUM_ACCENT_SOFT as nat, 450),
            wcag_contrast_meets(LUM_ACCENT as nat, LUM_CANVAS as nat, 450),
            wcag_contrast_meets(LUM_SURFACE as nat, LUM_ACCENT as nat, 450),
            wcag_contrast_meets(LUM_ACCENT_HOVER as nat, LUM_SURFACE_HOVER as nat, 450),
            wcag_contrast_meets(LUM_INK as nat, LUM_ACCENT_SOFT as nat, 700),
            wcag_contrast_meets(LUM_INK_SECONDARY as nat, LUM_ACCENT_SOFT as nat, 450),
            wcag_contrast_meets(LUM_SHIELD as nat, LUM_SHIELD_SOFT as nat, 700),
            wcag_contrast_meets(LUM_SHIELD as nat, LUM_SURFACE_SUBTLE as nat, 450),
            wcag_contrast_meets(LUM_HC_INK as nat, LUM_HC_AMBER_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_AMBER as nat, LUM_HC_AMBER_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_ACCENT as nat, LUM_HC_ACCENT_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_SURFACE as nat, LUM_HC_ACCENT as nat, 700),
            wcag_contrast_meets(LUM_HC_INK as nat, LUM_HC_ACCENT_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_INK_SECONDARY as nat, LUM_HC_ACCENT_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_SHIELD as nat, LUM_HC_SHIELD_SOFT as nat, 700),
            wcag_contrast_meets(LUM_HC_SHIELD as nat, LUM_HC_SURFACE_SUBTLE as nat, 700),
            // 4. 6-locale parity & RTL directionality
            c.dicts[l].contains_key(k),
            c.dicts[l][k].placeholders == c.dicts[Locale::En][k].placeholders,
            is_rtl(l) <==> l == Locale::Ar,
    {
        lemma_merge_ranges_valid(text.len(), raw_ranges);
        let merged = merge_highlight_ranges(raw_ranges);
        lemma_build_highlight_spans_conservation(text, merged, 0);
        assert(text.subrange(0, text.len() as int) =~= text);
        lemma_rtl_mirror_involution_preserves_layout_invariants(
            a,
            b,
            Rect { x: cx, y: cy, w: cw, h: ch },
            0,
        );
        lemma_i18n_total_coverage_and_parity(c, l, Locale::En, k);
    }

    // --- Checked Executable Refinements ---

    pub fn exec_validate_search_query(
        raw_query_bytes: u64,
        query_len: u64,
        token_count: u64,
        limit: u64,
        unpriced_only: bool,
        min_price_cents: Option<u64>,
        max_price_cents: Option<u64>,
    ) -> (res: bool)
        ensures
            res == (raw_query_bytes <= SEARCH_MAX_RAW_QUERY_BYTES
                && query_len <= SEARCH_MAX_QUERY_LEN
                && token_count <= SEARCH_MAX_TOKENS
                && limit >= 1
                && limit <= SEARCH_MAX_LIMIT
                && !(min_price_cents.is_some()
                    && max_price_cents.is_some()
                    && min_price_cents.unwrap() > max_price_cents.unwrap())
                && !(unpriced_only && (min_price_cents.is_some() || max_price_cents.is_some()))),
    {
        let range_inverted = match (min_price_cents, max_price_cents) {
            (Some(lo), Some(hi)) => lo > hi,
            _ => false,
        };
        let unpriced_conflict =
            unpriced_only && (min_price_cents.is_some() || max_price_cents.is_some());
        raw_query_bytes <= SEARCH_MAX_RAW_QUERY_BYTES
            && query_len <= SEARCH_MAX_QUERY_LEN
            && token_count <= SEARCH_MAX_TOKENS
            && limit >= 1
            && limit <= SEARCH_MAX_LIMIT
            && !range_inverted
            && !unpriced_conflict
    }

    pub fn exec_authorize_group_filter(
        has_filter: bool,
        group_exists: bool,
        is_member: bool,
    ) -> (res: Result<(), SearchError>)
        ensures
            (!has_filter || (group_exists && is_member)) ==> res.is_ok(),
            (has_filter && (!group_exists || !is_member))
                ==> res == Err(SearchError::GroupNotFoundOrForbidden),
    {
        if has_filter && (!group_exists || !is_member) {
            Err(SearchError::GroupNotFoundOrForbidden)
        } else {
            Ok(())
        }
    }

    pub fn exec_toolbar_visible(total_items: u64) -> (res: bool)
        ensures
            res == (total_items >= LIST_TOOLBAR_MIN_ITEMS),
    {
        total_items >= LIST_TOOLBAR_MIN_ITEMS
    }

    pub fn exec_validate_toolbar_contract(
        total_items: u64,
        primary_controls: u64,
        control_height_px: u64,
        inner_border_block_px: u64,
        outer_border_block_px: u64,
    ) -> (res: bool)
        ensures
            ({
                let tb = normalize_list_toolbar(
                    ListSurfaceId::MyWishlist,
                    total_items as nat,
                    total_items as nat,
                    false,
                    primary_controls as nat,
                    control_height_px as nat,
                    inner_border_block_px as nat,
                    outer_border_block_px as nat,
                );
                if total_items < LIST_TOOLBAR_MIN_ITEMS {
                    res && !tb.visible && tb.height_px == 0
                } else {
                    res == (
                        tb.visible
                            && tb.primary_controls >= 1
                            && tb.primary_controls <= MAX_TOOLBAR_PRIMARY_CONTROLS as nat
                            && tb.control_height_px == 44
                            && ((tb.inner_border_block_px == 2 && tb.outer_border_block_px == 2)
                                || (tb.inner_border_block_px == 4 && tb.outer_border_block_px == 4))
                            && tb.height_px <= TOOLBAR_MAX_HEIGHT_PX as nat
                    )
                }
            }),
    {
        if total_items < LIST_TOOLBAR_MIN_ITEMS {
            true
        } else {
            let borders_ok = (inner_border_block_px == 2 && outer_border_block_px == 2)
                || (inner_border_block_px == 4 && outer_border_block_px == 4);
            primary_controls >= 1
                && primary_controls <= MAX_TOOLBAR_PRIMARY_CONTROLS
                && control_height_px == 44
                && borders_ok
                && control_height_px + 8 + inner_border_block_px + outer_border_block_px
                    <= TOOLBAR_MAX_HEIGHT_PX
        }
    }

    pub fn exec_max_highlight_spans(range_count: u64) -> (res: u64)
        requires
            range_count <= 1_000_000,
        ensures
            res == 2 * range_count + 1,
    {
        2 * range_count + 1
    }

    pub fn scenario_search_and_ux_consistency() {
        // Query boundary & price-range checks (Theorem 53)
        let q_ok = exec_validate_search_query(
            SEARCH_MAX_RAW_QUERY_BYTES,
            SEARCH_MAX_QUERY_LEN,
            SEARCH_MAX_TOKENS,
            SEARCH_MAX_LIMIT,
            false,
            Some(1000),
            Some(5000),
        );
        let q_raw_over = exec_validate_search_query(
            SEARCH_MAX_RAW_QUERY_BYTES + 1,
            10,
            1,
            SEARCH_DEFAULT_LIMIT,
            false,
            None,
            None,
        );
        let q_len_over = exec_validate_search_query(
            201,
            SEARCH_MAX_QUERY_LEN + 1,
            1,
            SEARCH_DEFAULT_LIMIT,
            false,
            None,
            None,
        );
        let q_tok_over = exec_validate_search_query(
            20,
            20,
            SEARCH_MAX_TOKENS + 1,
            SEARCH_DEFAULT_LIMIT,
            false,
            None,
            None,
        );
        let q_lim_zero = exec_validate_search_query(10, 10, 1, 0, false, None, None);
        let q_lim_over = exec_validate_search_query(10, 10, 1, SEARCH_MAX_LIMIT + 1, false, None, None);
        let q_price_inv = exec_validate_search_query(10, 10, 1, 20, false, Some(5000), Some(1000));
        let q_unpriced_rng = exec_validate_search_query(10, 10, 1, 20, true, Some(1000), None);
        assert(
            q_ok
                && !q_raw_over
                && !q_len_over
                && !q_tok_over
                && !q_lim_zero
                && !q_lim_over
                && !q_price_inv
                && !q_unpriced_rng
        );

        // Uniform zero-oracle group filter authorization (Theorem 53)
        let g_ok = exec_authorize_group_filter(true, true, true);
        let g_unauth = exec_authorize_group_filter(true, true, false);
        let g_missing = exec_authorize_group_filter(true, false, false);
        assert(g_ok.is_ok() && g_unauth == g_missing);

        // Progressive disclosure & exact dual-border CSS height (Standard 56px & HC AAA 60px <= 64px)
        let tb_0 = exec_toolbar_visible(0);
        let tb_2 = exec_toolbar_visible(2);
        let tb_3 = exec_toolbar_visible(3);
        let tb_std_ok = exec_validate_toolbar_contract(10, 3, 44, 2, 2);
        let tb_hc_ok = exec_validate_toolbar_contract(10, 4, 44, 4, 4);
        let tb_cluttered = exec_validate_toolbar_contract(10, 5, 44, 2, 2);
        assert(!tb_0 && !tb_2 && tb_3 && tb_std_ok && tb_hc_ok && !tb_cluttered);

        // Concrete 10-slot desktop header width budget at 1024px aligned with static/css/layout.css:
        // [brand(160), group-select(152), new-group(112), join-group(108), global-search(44),
        //  lang-select(96), a11y(44), mail(44), avatar(46), logout(44)] + 9*4px gaps + 2*16px pad = 918px <= 1024px!
        proof {
            let slot_ws: Seq<nat> = seq![160nat, 152, 112, 108, 44, 96, 44, 44, 46, 44];
            let slot_hs: Seq<nat> = seq![44nat, 44, 44, 44, 44, 44, 44, 44, 44, 44];
            reveal_with_fuel(sum_nats, 12);
            assert(sum_nats(slot_ws) == 850nat);
            assert(flex_row_required_width(slot_ws, 4nat, 16nat) == 918nat);
            assert(flex_row_required_width(slot_ws, 4nat, 16nat) <= DESKTOP_SINGLE_ROW_MIN_W as nat);
            theorem_55_ux_consistency_progressive_disclosure_and_header_budget(
                ListSurfaceId::MyWishlist,
                ListSurfaceId::OthersWishlists,
                5,
                6,
                5,
                6,
                false,
                true,
                3,
                4,
                44,
                44,
                2,
                2,
                4,
                4,
                1024,
                1024,
                73,
                slot_ws,
                slot_hs,
                4,
                16,
                4,
            );
        }

        // Safe highlight span bound (Theorem 56)
        let spans = exec_max_highlight_spans(3);
        assert(spans == 7);
    }
}

// ============================================================================
// SECTION 15: CONTINUOUS INTEGRATION (THEOREM 57)
// ============================================================================

pub mod ci_proofs {
    use vstd::prelude::*;

    pub ghost enum Outcome {
        Success,
        Failure,
        Cancelled,
        Skipped,
    }

    /// Ordered, mandatory steps with no tolerated errors. Keep the first
    /// unsuccessful outcome even if later steps succeed or are skipped.
    pub open spec fn job_result(steps: Seq<Outcome>) -> Outcome
        decreases steps.len(),
    {
        if steps.len() == 0 {
            Outcome::Skipped
        } else if steps.len() == 1 {
            steps.last()
        } else {
            let prefix = job_result(steps.drop_last());
            if prefix == Outcome::Success { steps.last() } else { prefix }
        }
    }

    pub proof fn lemma_job_success(steps: Seq<Outcome>)
        ensures
            job_result(steps) == Outcome::Success <==> (
                steps.len() > 0
                && forall|i: int| 0 <= i < steps.len() ==> steps[i] == Outcome::Success
            ),
        decreases steps.len(),
    {
        if steps.len() > 1 {
            let prefix = steps.drop_last();
            lemma_job_success(prefix);
            assert forall|i: int| 0 <= i < prefix.len() implies prefix[i] == steps[i] by {}
        }
    }

    /// Theorem 57: Both parallel CI jobs must contain steps. No unsuccessful
    /// step in either job can be masked by a successful sibling job.
    pub proof fn theorem_57_ci_requires_all_steps(rust: Seq<Outcome>, formal: Seq<Outcome>)
        ensures
            (job_result(rust) == Outcome::Success && job_result(formal) == Outcome::Success)
            <==> (
                rust.len() > 0 && formal.len() > 0
                && (forall|i: int| 0 <= i < rust.len() ==> rust[i] == Outcome::Success)
                && (forall|i: int| 0 <= i < formal.len() ==> formal[i] == Outcome::Success)
            ),
    {
        lemma_job_success(rust);
        lemma_job_success(formal);
    }
}

// ============================================================================
// SECTION 16: FAMILY PHOTOS AND ASSIGNED AVATAR STACKS (Theorems 58–60)
// ============================================================================
pub mod family_photo_proofs {
    use super::*;

    // Each entry is a subgroup's current avatar ID after validation and quota checks.
    pub type Photos = Map<SubgroupId, nat>;

    pub open spec fn can_edit(s: SystemState, actor: UserId, group: GroupId, sg: SubgroupId) -> bool {
        s.groups.contains_key(group) && s.groups[group].members.contains(actor)
            && s.subgroups.contains_key(sg) && s.subgroups[sg].group_id == group
    }

    pub open spec fn set_photo(
        s: SystemState, photos: Photos, actor: UserId, group: GroupId,
        sg: SubgroupId, replacement: Option<nat>,
    ) -> Photos {
        if !can_edit(s, actor, group, sg) {
            photos
        } else {
            match replacement {
                Some(id) => photos.insert(sg, id),
                None => photos.remove(sg),
            }
        }
    }

    // GET /avatars/{id} receives only the ID. It needs a live reference in a viewer's group.
    pub open spec fn can_read(s: SystemState, photos: Photos, viewer: UserId, id: nat) -> bool {
        exists|sg: SubgroupId| photos.contains_key(sg) && photos[sg] == id
            && s.subgroups.contains_key(sg)
            && s.groups.contains_key(s.subgroups[sg].group_id)
            && s.groups[s.subgroups[sg].group_id].members.contains(viewer)
    }

    /// Theorem 58. Rejected edits are atomic, and accepted edits preserve every other
    /// family. A fresh upload becomes readable exactly by the owning group's members.
    pub proof fn theorem_58_family_photo_isolation(
        s: SystemState, photos: Photos, actor: UserId, group: GroupId,
        sg: SubgroupId, replacement: Option<nat>, viewer: UserId,
    )
        requires
            match replacement { Some(id) => !photos.values().contains(id), None => true },
        ensures
            ({
                let next = set_photo(s, photos, actor, group, sg, replacement);
                &&& (!s.groups.contains_key(group) || !s.groups[group].members.contains(actor)
                    || !s.subgroups.contains_key(sg) || s.subgroups[sg].group_id != group)
                    ==> next == photos
                &&& forall|other: SubgroupId| other != sg ==>
                    (next.contains_key(other) == photos.contains_key(other)
                        && (photos.contains_key(other) ==> next[other] == photos[other]))
                &&& can_edit(s, actor, group, sg) ==> match replacement {
                    Some(id) => next.contains_key(sg) && next[sg] == id
                        && (can_read(s, next, viewer, id) == s.groups[group].members.contains(viewer)),
                    None => !next.contains_key(sg),
                }
            }),
    {
        let next = set_photo(s, photos, actor, group, sg, replacement);
        if can_edit(s, actor, group, sg) {
            if let Some(id) = replacement {
                assert forall|other: SubgroupId| next.contains_key(other) && next[other] == id
                    implies other == sg by {
                    if other != sg {
                        assert(photos.values().contains(id));
                    }
                }
                assert(next.contains_key(sg) && next[sg] == id);
            }
        }
    }

    /// Theorem 59. Replacing or deleting the sole reference revokes the old URL
    /// for all viewers, even if physical deletion of the file is delayed.
    pub proof fn theorem_59_family_photo_revocation(
        s: SystemState, photos: Photos, actor: UserId, group: GroupId,
        sg: SubgroupId, replacement: Option<nat>, viewer: UserId,
    )
        requires
            can_edit(s, actor, group, sg),
            photos.contains_key(sg),
            forall|other: SubgroupId| photos.contains_key(other) && other != sg
                ==> photos[other] != photos[sg],
            replacement != Some(photos[sg]),
        ensures
            !can_read(s, set_photo(s, photos, actor, group, sg, replacement), viewer, photos[sg]),
    {
        let next = set_photo(s, photos, actor, group, sg, replacement);
        assert forall|other: SubgroupId| next.contains_key(other)
            implies next[other] != photos[sg] by {
            if other != sg {
                assert(photos.contains_key(other) && next[other] == photos[other]);
            }
        }
    }

    // Each row represents one effective avatar or initials in the group detail response.
    #[derive(PartialEq, Eq, Structural, Copy, Clone)]
    pub enum Person {
        Account(UserId),
        Managed(ManagedPersonId),
        Pending(u64),
    }

    pub type Row = (Person, Option<SubgroupId>);

    #[derive(PartialEq, Eq, Structural, Copy, Clone)]
    pub enum Mode { Photo, Stack, Emblem }

    pub open spec fn assigned(rows: Seq<Row>, sg: SubgroupId) -> Seq<Row> {
        rows.filter(|r: Row| r.1 == Some(sg))
    }

    /// Theorem 60. An arbitrary row is in the fallback iff it belongs to this family.
    /// No limit on the number of people or requirement for a personal image.
    pub proof fn theorem_60_family_stack_exact(rows: Seq<Row>, sg: SubgroupId, row: Row)
        ensures
            assigned(rows, sg).contains(row) == (rows.contains(row) && row.1 == Some(sg)),
    {
        let pred = |r: Row| r.1 == Some(sg);
        if assigned(rows, sg).contains(row) {
            rows.lemma_filter_contains_rev(pred, row);
            rows.lemma_filter_pred(pred, assigned(rows, sg).index_of(row));
        }
        if rows.contains(row) && row.1 == Some(sg) {
            rows.lemma_filter_contains(pred, rows.index_of(row));
        }
    }

    /// Executable refinement of the display rule over account + managed + pending
    /// rows. A failed image load takes the same path as an absent family photo.
    pub fn exec_family_avatar(
        rows: &Vec<Row>, sg: SubgroupId, has_photo: bool, load_failed: bool,
    ) -> (out: (Mode, Vec<Row>))
        ensures
            (out.0 == Mode::Photo) == (has_photo && !load_failed),
            out.1@ == if has_photo && !load_failed { Seq::empty() } else { assigned(rows@, sg) },
            (out.0 == Mode::Stack) == (out.1.len() > 0),
            (out.0 == Mode::Emblem) == ((!has_photo || load_failed) && assigned(rows@, sg).len() == 0),
    {
        let mut stack = Vec::new();
        if has_photo && !load_failed {
            return (Mode::Photo, stack);
        }
        let mut i = 0;
        while i < rows.len()
            invariant
                i <= rows.len(),
                stack@ == assigned(rows@.take(i as int), sg),
            decreases rows.len() - i,
        {
            let row = rows[i];
            proof {
                let prefix = rows@.take(i as int);
                assert(rows@.take(i + 1) =~= prefix.push(row));
                prefix.lemma_filter_push(row, |r: Row| r.1 == Some(sg));
            }
            if let Some(id) = row.1 {
                if id == sg {
                    stack.push(row);
                }
            }
            i += 1;
        }
        assert(rows@.take(i as int) =~= rows@);
        (if stack.len() == 0 { Mode::Emblem } else { Mode::Stack }, stack)
    }
}

fn main() {
    scenario_individual_privacy();
    scenario_managed_person_visibility();
    scenario_subgroup_privacy_and_conflict();
    scenario_private_budgets();
    scenario_safe_group_deletion();
    scenario_third_party_mail_surprise_shield();
    scenario_group_admins_and_reveal_toggle();
    scenario_multicountry_compliance_lifecycle();
    i18n_proofs::scenario_i18n_invariants();
    visual_layout_proofs::scenario_visual_layout_and_a11y();
    avatar_proofs::scenario_avatar_invariants();
    search_and_ux_consistency_proofs::scenario_search_and_ux_consistency();
}

} // verus!
