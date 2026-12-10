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
//! 8. **Inductive System Invariant Preservation & Verified Executable Refinement**:
//!    - `wf` holds for `init_state()`, is preserved by every transition, and holds
//!      for every reachable state along any finite sequence of actions.
//!    - Concrete executable Rust state machine (`ExecSystemState`) and
//!      `exec_budget_status` provably refine the abstract specification with ZERO
//!      shortcuts (`admit`, `assume`, `external_body`, `unsafe`).
//! 9. **Children's Data Minimization (GDPR Art. 8 / US COPPA)**:
//!    - Every `ManagedPerson` tracks `is_minor`, `guardian_confirmed`, `has_email`.
//!    - `wf` enforces `mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email)`.
//!    - `create_managed_person` / `add_managed_person` and `update_managed_person`
//!      reject violations with `Err(ProtocolError::MinorPolicyViolation)`.
//! 10. **Consent & Global Privacy Control (ePrivacy / GDPR Art. 7 / CCPA GPC)**:
//!     - Per-user `ConsentRecord` in `SystemState.consents` enforces `essential == true`
//!       and `gpc_honored ==> (!preferences && !external_media)`.
//!     - `record_consent` (1-to-1 with production `resolve_consent`) forces non-essential
//!       categories off whenever `gpc_active && !explicit_override`, and honors explicit
//!       user overrides while setting `gpc_honored = gpc_active && !req_prefs && !req_ext_media`.
//!     - `view_consent` is strictly private (`viewer == owner`).
//! 11. **GDPR Art. 15 & Art. 20 Data Export Preserves Surprise Shield Blindness**:
//!     - `export_user_data(s, actor)` exports consent, private budgets, buying
//!       commitments, and `my_wishes` (personal AND subgroup wishes projected via
//!       `project_present`).
//!     - Proves every wish in `my_wishes` has `claimed_by.is_none() && !purchased`
//!       and proves full observational non-interference across states differing in
//!       claim/purchase status of any personal or subgroup wish of `actor`.
//! 12. **GDPR Art. 17 / CCPA Right to Erasure (`erase_user`)**:
//!     - Releases all claims by `actor`, removes `AccountUser(actor)` presents,
//!       removes `actor` from all groups and subgroups, and deletes all budgets
//!       and consents of `actor` while preserving `wf` and ensuring released gifts
//!       can be immediately claimed by remaining group members.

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
    pub members: Set<UserId>,
}

/// Abstract specification model of a non-login managed person (e.g., a child).
pub ghost struct ManagedPerson {
    pub id: ManagedPersonId,
    pub group_id: GroupId,
    pub created_by: UserId,
    pub is_minor: bool,
    pub guardian_confirmed: bool,
    pub has_email: bool,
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

/// Abstract specification model of a user's privacy consent & GPC record.
pub ghost struct ConsentRecord {
    pub owner: UserId,
    pub policy_version: nat,
    pub essential: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_honored: bool,
}

/// Abstract specification model of the entire gift-matching system state.
pub ghost struct SystemState {
    pub groups: Map<GroupId, Group>,
    pub managed_persons: Map<ManagedPersonId, ManagedPerson>,
    pub subgroups: Map<SubgroupId, Subgroup>,
    pub presents: Map<PresentId, Present>,
    pub budgets: Map<(GroupId, UserId), BudgetPlan>,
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

/// GDPR Art. 15 / Art. 20 user data export projection.
pub ghost struct UserDataExportView {
    pub owner: UserId,
    pub consent: Option<ConsentRecord>,
    pub private_budgets: Map<GroupId, BudgetPlan>,
    pub buying_commitments: Map<PresentId, PresentView>,
    pub my_wishes: Map<PresentId, PresentView>,
}

/// All protocol actions for inductive trace verification.
pub ghost enum Action {
    CreateGroup { group_id: GroupId, creator: UserId },
    JoinGroup { group_id: GroupId, user: UserId },
    CreateManagedPerson {
        actor: UserId,
        group_id: GroupId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        guardian_confirmed: bool,
        has_email: bool,
    },
    UpdateManagedPerson {
        actor: UserId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        guardian_confirmed: bool,
        has_email: bool,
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
    RecordConsent {
        actor: UserId,
        policy_version: nat,
        req_prefs: bool,
        req_ext_media: bool,
        gpc_active: bool,
        explicit_override: bool,
    },
    EraseUser {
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

/// Authorization predicate for editing or removing an existing present.
/// Matches production `src/domain/rules.rs::can_manage_present`:
/// - `AccountUser(u)` => only `actor == u`
/// - `ManagedPerson(_)` => ANY signed-in member of `p.group_id` (both parents/relatives)
/// - `Subgroup(_)` => members of the target subgroup OR `p.created_by`
/// Does NOT inspect `claimed_by` or `purchased` (preventing oracle leaks).
pub open spec fn can_manage_present(s: SystemState, p: Present, actor: UserId) -> bool {
    s.groups.contains_key(p.group_id)
        && s.groups[p.group_id].members.contains(actor)
        && match p.target {
            RecipientTarget::AccountUser(u) => actor == u,
            RecipientTarget::ManagedPerson(_) => true,
            RecipientTarget::Subgroup(_) => is_recipient(s, p, actor) || actor == p.created_by,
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
        #[trigger] s.groups.contains_key(g_id) ==> s.groups[g_id].id == g_id
}

pub open spec fn wf_managed_persons(s: SystemState) -> bool {
    forall|mp_id: ManagedPersonId|
        #[trigger] s.managed_persons.contains_key(mp_id) ==> {
            let mp = s.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s.groups[p.group_id].members.contains(u) && p.created_by == u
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

pub open spec fn wf_consents(s: SystemState) -> bool {
    forall|u: UserId|
        #[trigger] s.consents.contains_key(u) ==> {
            let c = s.consents[u];
            &&& c.owner == u
            &&& c.essential == true
            &&& (c.gpc_honored ==> (!c.preferences && !c.external_media))
        }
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

/// Private consent read accessor.
/// Returns `Some(record)` ONLY when `viewer == owner` and a consent record exists.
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

/// GDPR Art. 15 & Art. 20 user data export projection.
/// Exports:
/// - `consent`: the user's own consent record
/// - `private_budgets`: the user's own per-group private budget plans
/// - `buying_commitments`: gifts the user claimed for others (projected for `actor`)
/// - `my_wishes`: ALL presents where `is_recipient(s, p, actor)` (BOTH personal
///   `AccountUser(actor)` wishes AND `Subgroup(sg)` shared wishes where `actor` is
///   in `sg`), projected via `project_present(s, p_id, actor)` so Surprise Shield
///   blindness is strictly preserved (GDPR Art. 15(4)).
pub open spec fn export_user_data(s: SystemState, actor: UserId) -> UserDataExportView {
    UserDataExportView {
        owner: actor,
        consent: view_consent(s, actor, actor),
        private_budgets: Map::new(
            s.groups.dom().filter(|g_id: GroupId| view_budget(s, g_id, actor, actor).is_some()),
            |g_id: GroupId| view_budget(s, g_id, actor, actor).unwrap(),
        ),
        buying_commitments: Map::new(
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
            members: Set::empty().insert(creator),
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
            members: old_g.members.insert(user),
        };
        Ok(SystemState {
            groups: s.groups.insert(group_id, new_g),
            ..s
        })
    }
}

pub open spec fn create_managed_person(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    guardian_confirmed: bool,
    has_email: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonAlreadyExists)
    } else if is_minor && (!guardian_confirmed || has_email) {
        Err(ProtocolError::MinorPolicyViolation)
    } else {
        let mp = ManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
            is_minor,
            guardian_confirmed,
            has_email,
        };
        Ok(SystemState {
            managed_persons: s.managed_persons.insert(mp_id, mp),
            ..s
        })
    }
}

/// Alias for `create_managed_person` matching GDPR Art. 8 / US COPPA terminology.
pub open spec fn add_managed_person(
    s: SystemState,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    guardian_confirmed: bool,
    has_email: bool,
) -> Result<SystemState, ProtocolError> {
    create_managed_person(s, actor, group_id, mp_id, is_minor, guardian_confirmed, has_email)
}

/// Updates a managed person's COPPA / GDPR Art. 8 metadata, rejecting any minor
/// without guardian confirmation or with an email stored.
pub open spec fn update_managed_person(
    s: SystemState,
    actor: UserId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    guardian_confirmed: bool,
    has_email: bool,
) -> Result<SystemState, ProtocolError> {
    if !s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonNotFound)
    } else {
        let old_mp = s.managed_persons[mp_id];
        if !s.groups.contains_key(old_mp.group_id)
            || !s.groups[old_mp.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if is_minor && (!guardian_confirmed || has_email) {
            Err(ProtocolError::MinorPolicyViolation)
        } else {
            let new_mp = ManagedPerson {
                is_minor,
                guardian_confirmed,
                has_email,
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

/// Records a user's privacy consent preferences while unconditionally enforcing
/// `essential == true` and honoring Global Privacy Control (`gpc_active`) with
/// optional `explicit_override` (1-to-1 with production `src/domain/rules.rs::resolve_consent`):
/// - When `gpc_active && !explicit_override`: forces `preferences = false`,
///   `external_media = false`, `gpc_honored = true`.
/// - Otherwise: honors `(req_prefs, req_ext_media)` and sets
///   `gpc_honored = gpc_active && !req_prefs && !req_ext_media`.
pub open spec fn record_consent(
    s: SystemState,
    actor: UserId,
    policy_version: nat,
    req_prefs: bool,
    req_ext_media: bool,
    gpc_active: bool,
    explicit_override: bool,
) -> Result<SystemState, ProtocolError> {
    let rec = if gpc_active && !explicit_override {
        ConsentRecord {
            owner: actor,
            policy_version,
            essential: true,
            preferences: false,
            external_media: false,
            gpc_honored: true,
        }
    } else {
        ConsentRecord {
            owner: actor,
            policy_version,
            essential: true,
            preferences: req_prefs,
            external_media: req_ext_media,
            gpc_honored: gpc_active && !req_prefs && !req_ext_media,
        }
    };
    Ok(SystemState {
        consents: s.consents.insert(actor, rec),
        ..s
    })
}

/// GDPR Art. 17 / CCPA Right to Erasure (`erase_user`):
/// - Releases all claims where `p.claimed_by == Some(actor)` (`claimed_by = None, purchased = false`),
/// - Removes all presents where `p.target == AccountUser(actor)`,
/// - Removes `actor` from every group's `members` and every subgroup's `account_members`,
/// - Removes all `budgets` keyed by `(_, actor)` and `consents` keyed by `actor`.
pub open spec fn erase_user(s: SystemState, actor: UserId) -> SystemState {
    SystemState {
        groups: Map::new(
            s.groups.dom(),
            |g_id: GroupId| Group {
                id: s.groups[g_id].id,
                members: s.groups[g_id].members.remove(actor),
            },
        ),
        managed_persons: s.managed_persons,
        subgroups: Map::new(
            s.subgroups.dom(),
            |sg_id: SubgroupId| Subgroup {
                id: s.subgroups[sg_id].id,
                group_id: s.subgroups[sg_id].group_id,
                account_members: s.subgroups[sg_id].account_members.remove(actor),
                managed_members: s.subgroups[sg_id].managed_members,
            },
        ),
        presents: Map::new(
            s.presents.dom().filter(
                |p_id: PresentId| s.presents[p_id].target != RecipientTarget::AccountUser(actor),
            ),
            |p_id: PresentId| {
                let p = s.presents[p_id];
                if p.claimed_by == Some(actor) {
                    Present {
                        claimed_by: None,
                        purchased: false,
                        ..p
                    }
                } else {
                    p
                }
            },
        ),
        budgets: Map::new(
            s.budgets.dom().filter(|key: (GroupId, UserId)| key.1 != actor),
            |key: (GroupId, UserId)| s.budgets[key],
        ),
        consents: s.consents.remove(actor),
    }
}

pub open spec fn step(s: SystemState, action: Action) -> Result<SystemState, ProtocolError> {
    match action {
        Action::CreateGroup { group_id, creator } => create_group(s, group_id, creator),
        Action::JoinGroup { group_id, user } => join_group(s, group_id, user),
        Action::CreateManagedPerson {
            actor,
            group_id,
            mp_id,
            is_minor,
            guardian_confirmed,
            has_email,
        } => {
            create_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            )
        }
        Action::UpdateManagedPerson {
            actor,
            mp_id,
            is_minor,
            guardian_confirmed,
            has_email,
        } => {
            update_managed_person(s, actor, mp_id, is_minor, guardian_confirmed, has_email)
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
        Action::RecordConsent {
            actor,
            policy_version,
            req_prefs,
            req_ext_media,
            gpc_active,
            explicit_override,
        } => {
            record_consent(
                s,
                actor,
                policy_version,
                req_prefs,
                req_ext_media,
                gpc_active,
                explicit_override,
            )
        }
        Action::EraseUser { actor } => Ok(erase_user(s, actor)),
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
        // Explicitly holds for the parent/creator who added the child's gift while still a member:
        s.groups[s.presents[p_id].group_id].members.contains(s.presents[p_id].created_by)
            ==> project_present(s, p_id, s.presents[p_id].created_by) == Some(PresentView {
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
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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
                &&& valid_price(q.price_cents)
                &&& match q.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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
                &&& valid_price(q.price_cents)
                &&& match q.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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
/// For `AccountUser` presents, only the recipient can add, edit, or remove their
/// wishlist item; `edit_present` preserves `claimed_by`/`purchased`, and all three
/// preserve `wf`.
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
            && actor != target_user)
            ==> edit_present(s, actor, p_id, content_id, price_cents).is_err(),
        (s.presents.contains_key(p_id)
            && s.presents[p_id].target == RecipientTarget::AccountUser(target_user)
            && actor != target_user)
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
                &&& valid_price(p.price_cents)
                &&& match p.target {
                    RecipientTarget::AccountUser(u) => {
                        s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies
            s_next.groups[g_id].id == g_id
        by {
            if g_id != group_id {
                assert(s.groups.contains_key(g_id));
                assert(s_next.groups[g_id] == s.groups[g_id]);
            }
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(mp_id) implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
        assert forall|g_id: GroupId| #[trigger] s_next.groups.contains_key(g_id) implies
            s_next.groups[g_id].id == g_id
        by {
            assert(s.groups.contains_key(g_id));
        }
    }
    assert(wf_managed_persons(s_next)) by {
        assert forall|mp_id: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(mp_id) implies {
            let mp = s_next.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_next.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
    guardian_confirmed: bool,
    has_email: bool,
)
    requires
        wf(s),
        create_managed_person(
            s,
            actor,
            group_id,
            mp_id,
            is_minor,
            guardian_confirmed,
            has_email,
        ).is_ok(),
    ensures
        wf(
            create_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            ).unwrap(),
        ),
{
    let s_next = create_managed_person(
        s,
        actor,
        group_id,
        mp_id,
        is_minor,
        guardian_confirmed,
        has_email,
    ).unwrap();
    assert(wf_managed_persons(s_next)) by {
        assert forall|k: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(k) implies {
            let mp = s_next.managed_persons[k];
            &&& mp.id == k
            &&& s_next.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
    guardian_confirmed: bool,
    has_email: bool,
)
    requires
        wf(s),
        update_managed_person(s, actor, mp_id, is_minor, guardian_confirmed, has_email).is_ok(),
    ensures
        wf(
            update_managed_person(s, actor, mp_id, is_minor, guardian_confirmed, has_email).unwrap(),
        ),
{
    let s_next =
        update_managed_person(s, actor, mp_id, is_minor, guardian_confirmed, has_email).unwrap();
    assert(wf_managed_persons(s_next)) by {
        assert forall|k: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(k) implies {
            let mp = s_next.managed_persons[k];
            &&& mp.id == k
            &&& s_next.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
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
                if m != mp_id {
                    assert(s_next.managed_persons[m] == s.managed_persons[m]);
                } else {
                    assert(s_next.managed_persons[m].group_id == s.managed_persons[m].group_id);
                }
            }
        }
    }
    assert(wf_presents(s_next)) by {
        assert forall|p_id: PresentId| #[trigger] s_next.presents.contains_key(p_id) implies {
            let p = s_next.presents[p_id];
            &&& p.id == p_id
            &&& s_next.groups.contains_key(p.group_id)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
                    if m != mp_id {
                        assert(s_next.managed_persons[m] == s.managed_persons[m]);
                    } else {
                        assert(s_next.managed_persons[m].group_id == s.managed_persons[m].group_id);
                    }
                }
                _ => {}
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[p.group_id].members.contains(u) && p.created_by == u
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
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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
            &&& valid_price(q.price_cents)
            &&& match q.target {
                RecipientTarget::AccountUser(u) => {
                    s_next.groups[q.group_id].members.contains(u) && q.created_by == u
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

pub proof fn lemma_record_consent_preserves_wf(
    s: SystemState,
    actor: UserId,
    policy_version: nat,
    req_prefs: bool,
    req_ext_media: bool,
    gpc_active: bool,
    explicit_override: bool,
)
    requires
        wf(s),
    ensures
        record_consent(
            s,
            actor,
            policy_version,
            req_prefs,
            req_ext_media,
            gpc_active,
            explicit_override,
        ).is_ok(),
        wf(
            record_consent(
                s,
                actor,
                policy_version,
                req_prefs,
                req_ext_media,
                gpc_active,
                explicit_override,
            ).unwrap(),
        ),
{
    let s_next = record_consent(
        s,
        actor,
        policy_version,
        req_prefs,
        req_ext_media,
        gpc_active,
        explicit_override,
    ).unwrap();
    assert(wf_consents(s_next)) by {
        assert forall|u: UserId| #[trigger] s_next.consents.contains_key(u) implies {
            let c = s_next.consents[u];
            &&& c.owner == u
            &&& c.essential == true
            &&& (c.gpc_honored ==> (!c.preferences && !c.external_media))
        } by {
            if u != actor {
                assert(s.consents.contains_key(u));
                assert(s_next.consents[u] == s.consents[u]);
            }
        }
    }
}

/// Theorem 16 (GDPR Art. 17 / CCPA Right to Erasure):
/// `erase_user(s, actor)`:
/// 1. Preserves global well-formedness `wf(s')`;
/// 2. Removes all PII & memberships of `actor` (ZERO presents claimed by `actor`,
///    ZERO presents targeting `AccountUser(actor)`, ZERO group memberships, ZERO
///    subgroup memberships, ZERO budgets, ZERO consent records);
/// 3. Releases every gift `p_id` previously claimed by `actor` (`claimed_by == None && !purchased`)
///    so that ANY other non-recipient group member `other_buyer` can immediately claim it
///    (zero deadlocked gifts for remaining users!).
pub proof fn lemma_account_erasure_preserves_wf_and_removes_pii(
    s: SystemState,
    actor: UserId,
)
    requires
        wf(s),
    ensures
        ({
            let s_erased = erase_user(s, actor);
            &&& wf(s_erased)
            // Zero deadlocked claims by `actor`
            &&& (forall|p_id: PresentId|
                #[trigger] s_erased.presents.contains_key(p_id)
                    ==> s_erased.presents[p_id].claimed_by != Some(actor))
            // Zero personal presents targeting `AccountUser(actor)`
            &&& (forall|p_id: PresentId|
                #[trigger] s_erased.presents.contains_key(p_id)
                    ==> s_erased.presents[p_id].target != RecipientTarget::AccountUser(actor))
            // `actor` is in ZERO groups and ZERO subgroups
            &&& (forall|g_id: GroupId|
                #[trigger] s_erased.groups.contains_key(g_id)
                    ==> !s_erased.groups[g_id].members.contains(actor))
            &&& (forall|sg_id: SubgroupId|
                #[trigger] s_erased.subgroups.contains_key(sg_id)
                    ==> !s_erased.subgroups[sg_id].account_members.contains(actor))
            // `actor` has ZERO budgets and ZERO consent records
            &&& (forall|key: (GroupId, UserId)|
                #[trigger] s_erased.budgets.contains_key(key) ==> key.1 != actor)
            &&& !s_erased.consents.contains_key(actor)
            // Every previously claimed gift by `actor` is retained, released (`None, false`),
            // and immediately claimable by any other non-recipient group member!
            &&& (forall|p_id: PresentId|
                #[trigger] s.presents.contains_key(p_id)
                    && s.presents[p_id].claimed_by == Some(actor)
                    ==> s_erased.presents.contains_key(p_id)
                        && s_erased.presents[p_id].claimed_by.is_none()
                        && !s_erased.presents[p_id].purchased)
            &&& (forall|p_id: PresentId, other_buyer: UserId|
                #[trigger] s.presents.contains_key(p_id)
                    && s.presents[p_id].claimed_by == Some(actor)
                    && other_buyer != actor
                    && s.groups[s.presents[p_id].group_id].members.contains(other_buyer)
                    && !is_recipient(s, s.presents[p_id], other_buyer)
                    ==> #[trigger] claim_present(s_erased, other_buyer, p_id).is_ok()
                        && claim_present(s_erased, other_buyer, p_id)
                            .unwrap()
                            .presents[p_id]
                            .claimed_by == Some(other_buyer))
        }),
{
    let s_erased = erase_user(s, actor);
    assert(wf_groups(s_erased)) by {
        assert forall|g_id: GroupId| #[trigger] s_erased.groups.contains_key(g_id) implies
            s_erased.groups[g_id].id == g_id
        by {
            assert(s.groups.contains_key(g_id));
        }
    }
    assert(wf_managed_persons(s_erased)) by {
        assert forall|mp_id: ManagedPersonId| #[trigger] s_erased.managed_persons.contains_key(mp_id) implies {
            let mp = s_erased.managed_persons[mp_id];
            &&& mp.id == mp_id
            &&& s_erased.groups.contains_key(mp.group_id)
            &&& (mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email))
        } by {
            assert(s.managed_persons.contains_key(mp_id));
            let mp = s.managed_persons[mp_id];
            assert(s.groups.contains_key(mp.group_id));
        }
    }
    assert(wf_subgroups(s_erased)) by {
        assert forall|sg_id: SubgroupId| #[trigger] s_erased.subgroups.contains_key(sg_id) implies {
            let sg = s_erased.subgroups[sg_id];
            &&& sg.id == sg_id
            &&& s_erased.groups.contains_key(sg.group_id)
            &&& (forall|u: UserId|
                #[trigger] sg.account_members.contains(u)
                    ==> s_erased.groups[sg.group_id].members.contains(u))
            &&& (forall|mp_id: ManagedPersonId|
                #[trigger] sg.managed_members.contains(mp_id)
                    ==> s_erased.managed_persons.contains_key(mp_id)
                        && s_erased.managed_persons[mp_id].group_id == sg.group_id)
        } by {
            assert(s.subgroups.contains_key(sg_id));
            let old_sg = s.subgroups[sg_id];
            let sg = s_erased.subgroups[sg_id];
            assert(s.groups.contains_key(old_sg.group_id));
            assert forall|u: UserId| #[trigger] sg.account_members.contains(u) implies
                s_erased.groups[sg.group_id].members.contains(u)
            by {
                assert(u != actor);
                assert(old_sg.account_members.contains(u));
                assert(s.groups[old_sg.group_id].members.contains(u));
            }
            assert forall|mp_id: ManagedPersonId| #[trigger] sg.managed_members.contains(mp_id) implies
                s_erased.managed_persons.contains_key(mp_id)
                    && s_erased.managed_persons[mp_id].group_id == sg.group_id
            by {
                assert(old_sg.managed_members.contains(mp_id));
            }
        }
    }
    assert(wf_subgroup_partition(s_erased)) by {
        assert forall|sg1: SubgroupId, sg2: SubgroupId, u: UserId|
            s_erased.subgroups.contains_key(sg1)
                && s_erased.subgroups.contains_key(sg2)
                && s_erased.subgroups[sg1].group_id == s_erased.subgroups[sg2].group_id
                && #[trigger] s_erased.subgroups[sg1].account_members.contains(u)
                && #[trigger] s_erased.subgroups[sg2].account_members.contains(u)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1].account_members.contains(u));
            assert(s.subgroups[sg2].account_members.contains(u));
        }
        assert forall|sg1: SubgroupId, sg2: SubgroupId, mp_id: ManagedPersonId|
            s_erased.subgroups.contains_key(sg1)
                && s_erased.subgroups.contains_key(sg2)
                && #[trigger] s_erased.subgroups[sg1].managed_members.contains(mp_id)
                && #[trigger] s_erased.subgroups[sg2].managed_members.contains(mp_id)
            implies sg1 == sg2
        by {
            assert(s.subgroups.contains_key(sg1));
            assert(s.subgroups.contains_key(sg2));
            assert(s.subgroups[sg1].managed_members.contains(mp_id));
            assert(s.subgroups[sg2].managed_members.contains(mp_id));
        }
    }
    assert(wf_presents(s_erased)) by {
        assert forall|p_id: PresentId| #[trigger] s_erased.presents.contains_key(p_id) implies {
            let p = s_erased.presents[p_id];
            &&& p.id == p_id
            &&& s_erased.groups.contains_key(p.group_id)
            &&& valid_price(p.price_cents)
            &&& match p.target {
                RecipientTarget::AccountUser(u) => {
                    s_erased.groups[p.group_id].members.contains(u) && p.created_by == u
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    s_erased.managed_persons.contains_key(mp_id)
                        && s_erased.managed_persons[mp_id].group_id == p.group_id
                }
                RecipientTarget::Subgroup(sg_id) => {
                    s_erased.subgroups.contains_key(sg_id)
                        && s_erased.subgroups[sg_id].group_id == p.group_id
                }
            }
            &&& match p.claimed_by {
                Some(buyer) => {
                    !is_recipient(s_erased, p, buyer)
                        && s_erased.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        } by {
            assert(s.presents.contains_key(p_id));
            let old_p = s.presents[p_id];
            let p = s_erased.presents[p_id];
            assert(old_p.target != RecipientTarget::AccountUser(actor));
            assert(s.groups.contains_key(old_p.group_id));
            match old_p.target {
                RecipientTarget::AccountUser(u) => {
                    assert(u != actor);
                    assert(s.groups[old_p.group_id].members.contains(u));
                    assert(s_erased.groups[p.group_id].members.contains(u));
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    assert(s.managed_persons.contains_key(mp_id));
                }
                RecipientTarget::Subgroup(sg_id) => {
                    assert(s.subgroups.contains_key(sg_id));
                    assert(s_erased.subgroups.contains_key(sg_id));
                }
            }
            if old_p.claimed_by == Some(actor) {
                assert(p.claimed_by.is_none());
                assert(!p.purchased);
            } else {
                match old_p.claimed_by {
                    Some(buyer) => {
                        assert(buyer != actor);
                        assert(s.groups[old_p.group_id].members.contains(buyer));
                        assert(s_erased.groups[p.group_id].members.contains(buyer));
                        assert(!is_recipient(s, old_p, buyer));
                        match p.target {
                            RecipientTarget::AccountUser(u) => {
                                assert(buyer != u);
                            }
                            RecipientTarget::ManagedPerson(_) => {}
                            RecipientTarget::Subgroup(sg_id) => {
                                assert(!s.subgroups[sg_id].account_members.contains(buyer));
                                assert(!s_erased.subgroups[sg_id].account_members.contains(buyer));
                            }
                        }
                        assert(!is_recipient(s_erased, p, buyer));
                    }
                    None => {}
                }
            }
        }
    }
    assert(wf_budgets(s_erased)) by {
        assert forall|key: (GroupId, UserId)| #[trigger] s_erased.budgets.contains_key(key) implies {
            let b = s_erased.budgets[key];
            &&& b.owner == key.1
            &&& s_erased.groups.contains_key(key.0)
            &&& s_erased.groups[key.0].members.contains(key.1)
            &&& (forall|sg_id: SubgroupId|
                #[trigger] b.subgroup_budgets.contains_key(sg_id)
                    ==> s_erased.subgroups.contains_key(sg_id)
                        && s_erased.subgroups[sg_id].group_id == key.0)
        } by {
            assert(s.budgets.contains_key(key));
            assert(key.1 != actor);
            assert(s.groups.contains_key(key.0));
            assert(s.groups[key.0].members.contains(key.1));
            assert(s_erased.groups[key.0].members.contains(key.1));
            let b = s.budgets[key];
            assert forall|sg_id: SubgroupId| #[trigger] b.subgroup_budgets.contains_key(sg_id) implies
                s_erased.subgroups.contains_key(sg_id) && s_erased.subgroups[sg_id].group_id == key.0
            by {
                assert(s.subgroups.contains_key(sg_id));
            }
        }
    }
    assert(wf_consents(s_erased)) by {
        assert forall|u: UserId| #[trigger] s_erased.consents.contains_key(u) implies {
            let c = s_erased.consents[u];
            &&& c.owner == u
            &&& c.essential == true
            &&& (c.gpc_honored ==> (!c.preferences && !c.external_media))
        } by {
            assert(u != actor);
            assert(s.consents.contains_key(u));
            assert(s_erased.consents[u] == s.consents[u]);
        }
    }
    // Prove every gift previously claimed by `actor` is released & immediately re-claimable.
    assert forall|p_id: PresentId|
        #[trigger] s.presents.contains_key(p_id) && s.presents[p_id].claimed_by == Some(actor)
        implies s_erased.presents.contains_key(p_id)
            && s_erased.presents[p_id].claimed_by.is_none()
            && !s_erased.presents[p_id].purchased
    by {
        let p = s.presents[p_id];
        assert(!is_recipient(s, p, actor));
        assert(p.target != RecipientTarget::AccountUser(actor));
    }
    assert forall|p_id: PresentId, other_buyer: UserId|
        #[trigger] s.presents.contains_key(p_id)
            && s.presents[p_id].claimed_by == Some(actor)
            && other_buyer != actor
            && s.groups[s.presents[p_id].group_id].members.contains(other_buyer)
            && !is_recipient(s, s.presents[p_id], other_buyer)
        implies #[trigger] claim_present(s_erased, other_buyer, p_id).is_ok()
            && claim_present(s_erased, other_buyer, p_id)
                .unwrap()
                .presents[p_id]
                .claimed_by == Some(other_buyer)
    by {
        let p = s.presents[p_id];
        assert(!is_recipient(s, p, actor));
        assert(p.target != RecipientTarget::AccountUser(actor));
        assert(s_erased.presents.contains_key(p_id));
        let p_after = s_erased.presents[p_id];
        assert(p_after.group_id == p.group_id);
        assert(s_erased.groups.contains_key(p_after.group_id));
        assert(s_erased.groups[p_after.group_id].members.contains(other_buyer));
        match p.target {
            RecipientTarget::AccountUser(u) => {
                assert(other_buyer != u);
            }
            RecipientTarget::ManagedPerson(_) => {}
            RecipientTarget::Subgroup(sg_id) => {
                assert(!s.subgroups[sg_id].account_members.contains(other_buyer));
                assert(!s_erased.subgroups[sg_id].account_members.contains(other_buyer));
            }
        }
        assert(!is_recipient(s_erased, p_after, other_buyer));
        assert(p_after.claimed_by.is_none());
    }
}

/// Single-step inductive preservation theorem over ALL 19 protocol actions.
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
        Action::CreateManagedPerson {
            actor,
            group_id,
            mp_id,
            is_minor,
            guardian_confirmed,
            has_email,
        } => {
            lemma_create_managed_person_preserves_wf(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            );
        }
        Action::UpdateManagedPerson {
            actor,
            mp_id,
            is_minor,
            guardian_confirmed,
            has_email,
        } => {
            lemma_update_managed_person_preserves_wf(
                s,
                actor,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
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
        Action::RecordConsent {
            actor,
            policy_version,
            req_prefs,
            req_ext_media,
            gpc_active,
            explicit_override,
        } => {
            lemma_record_consent_preserves_wf(
                s,
                actor,
                policy_version,
                req_prefs,
                req_ext_media,
                gpc_active,
                explicit_override,
            );
        }
        Action::EraseUser { actor } => {
            lemma_account_erasure_preserves_wf_and_removes_pii(s, actor);
        }
    }
}

/// Multi-step trace induction theorem:
/// Starting from `init_state()`, ANY arbitrary sequence of protocol actions across
/// groups, managed persons, subgroups, presents, claims, purchases, budgets,
/// consents, and account erasures yields a well-formed state satisfying all
/// privacy, exclusivity, subgroup partitioning, price bound, budget isolation,
/// COPPA/GDPR Art. 8 minor minimization, and GPC consent invariants.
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
// 8b. Regulatory & Privacy Compliance Theorems (GDPR / COPPA / ePrivacy / CCPA)
// ============================================================================

/// Theorem 17 (Children's Data Minimization — GDPR Art. 8 / US COPPA):
/// 1. In any well-formed state `s`, NO minor has an email stored AND EVERY minor
///    has verified guardian confirmation (`mp.is_minor ==> (mp.guardian_confirmed && !mp.has_email)`).
/// 2. Preserved across every valid single-step transition `step(s, action)`.
/// 3. Holds across ANY arbitrary finite execution trace `run_trace(init_state(), actions)`.
/// 4. Both `add_managed_person` (`create_managed_person`) and `update_managed_person`
///    reject any violating minor input (`is_minor && (!guardian_confirmed || has_email)`)
///    with `Err(ProtocolError::MinorPolicyViolation)`.
pub proof fn lemma_minor_data_minimization(
    s: SystemState,
    action: Action,
    actions: Seq<Action>,
    actor: UserId,
    group_id: GroupId,
    mp_id: ManagedPersonId,
    is_minor: bool,
    guardian_confirmed: bool,
    has_email: bool,
)
    requires
        wf(s),
    ensures
        // 1. Current well-formed state guarantee
        forall|id: ManagedPersonId|
            #[trigger] s.managed_persons.contains_key(id) && s.managed_persons[id].is_minor
                ==> (s.managed_persons[id].guardian_confirmed && !s.managed_persons[id].has_email),
        // 2. Single-step transition preservation
        step(s, action).is_ok() ==> (
            forall|id: ManagedPersonId|
                #[trigger] step(s, action).unwrap().managed_persons.contains_key(id)
                    && step(s, action).unwrap().managed_persons[id].is_minor
                    ==> (step(s, action).unwrap().managed_persons[id].guardian_confirmed
                        && !step(s, action).unwrap().managed_persons[id].has_email)
        ),
        // 3. Arbitrary trace guarantee from `init_state()`
        forall|id: ManagedPersonId|
            #[trigger] run_trace(init_state(), actions).managed_persons.contains_key(id)
                && run_trace(init_state(), actions).managed_persons[id].is_minor
                ==> (run_trace(init_state(), actions).managed_persons[id].guardian_confirmed
                    && !run_trace(init_state(), actions).managed_persons[id].has_email),
        // 4. `add_managed_person` rejects minor policy violations
        (s.groups.contains_key(group_id)
            && s.groups[group_id].members.contains(actor)
            && !s.managed_persons.contains_key(mp_id)
            && is_minor
            && (!guardian_confirmed || has_email))
            ==> add_managed_person(
                s,
                actor,
                group_id,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            ) == Err(ProtocolError::MinorPolicyViolation),
        // 5. `update_managed_person` rejects minor policy violations
        (s.managed_persons.contains_key(mp_id)
            && s.groups.contains_key(s.managed_persons[mp_id].group_id)
            && s.groups[s.managed_persons[mp_id].group_id].members.contains(actor)
            && is_minor
            && (!guardian_confirmed || has_email))
            ==> update_managed_person(s, actor, mp_id, is_minor, guardian_confirmed, has_email)
                == Err(ProtocolError::MinorPolicyViolation),
{
    if step(s, action).is_ok() {
        lemma_step_preserves_wf(s, action);
    }
    lemma_trace_preserves_wf(actions);
}

/// Theorem 18 (Consent & Global Privacy Control — ePrivacy / GDPR Art. 7 / CCPA GPC):
/// Aligned 1-to-1 with production `src/domain/rules.rs::resolve_consent`:
/// - `essential` is ALWAYS `true`;
/// - Default GPC opt-out branch (`!explicit_override && gpc_active`): ALWAYS sets
///   `preferences == false && external_media == false && gpc_honored == true`;
/// - Explicit override (or non-GPC) branch (`explicit_override || !gpc_active`): honors
///   `(req_prefs, req_ext_media)` while setting `gpc_honored == (gpc_active && !req_prefs && !req_ext_media)`;
/// - Across BOTH branches, `wf_consents` holds unconditionally (`gpc_honored ==> (!preferences && !external_media)`);
/// - Consent records are strictly private (`view_consent(s, owner, viewer)` returns
///   `Some` ONLY when `viewer == owner`);
/// - Preserves global well-formedness `wf(s')`.
pub proof fn lemma_consent_gpc_and_privacy(
    s: SystemState,
    actor: UserId,
    policy_version: nat,
    req_prefs: bool,
    req_ext_media: bool,
    gpc_active: bool,
    explicit_override: bool,
    other_viewer: UserId,
)
    requires
        wf(s),
        other_viewer != actor,
    ensures
        record_consent(
            s,
            actor,
            policy_version,
            req_prefs,
            req_ext_media,
            gpc_active,
            explicit_override,
        ).is_ok(),
        ({
            let s_next = record_consent(
                s,
                actor,
                policy_version,
                req_prefs,
                req_ext_media,
                gpc_active,
                explicit_override,
            ).unwrap();
            let c = s_next.consents[actor];
            &&& wf(s_next)
            &&& wf_consents(s_next)
            &&& s_next.consents.contains_key(actor)
            &&& c.owner == actor
            &&& c.policy_version == policy_version
            &&& c.essential == true
            // Default GPC opt-out branch
            &&& ((!explicit_override && gpc_active) ==> (
                !c.preferences && !c.external_media && c.gpc_honored
            ))
            // Explicit override (or non-GPC) branch
            &&& ((explicit_override || !gpc_active) ==> (
                c.preferences == req_prefs
                    && c.external_media == req_ext_media
                    && c.gpc_honored == (gpc_active && !req_prefs && !req_ext_media)
            ))
            // Unconditional GPC invariant across BOTH branches
            &&& (c.gpc_honored ==> (!c.preferences && !c.external_media))
            &&& view_consent(s_next, actor, actor) == Some(c)
            &&& view_consent(s_next, actor, other_viewer).is_none()
            &&& (forall|owner: UserId, viewer: UserId|
                #[trigger] view_consent(s_next, owner, viewer).is_some() ==> viewer == owner)
            &&& (forall|owner: UserId, viewer: UserId|
                #[trigger] view_consent(s, owner, viewer).is_some() ==> viewer == owner)
        }),
{
    lemma_record_consent_preserves_wf(
        s,
        actor,
        policy_version,
        req_prefs,
        req_ext_media,
        gpc_active,
        explicit_override,
    );
}

/// Theorem 19 (GDPR Art. 15 & Art. 20 Data Export Preserves Surprise Shield Blindness — GDPR Art. 15(4)):
/// 1. For EVERY present view in `export_user_data(s1, actor).my_wishes` (covering BOTH
///    personal `AccountUser(actor)` wishes AND `Subgroup(sg)` shared wishes where `actor`
///    is in `sg`), `view.claimed_by.is_none() && !view.purchased`!
/// 2. **Non-Interference**: Given two well-formed states `s1` and `s2` differing ONLY in
///    `claimed_by`/`purchased` on any present `p_id` where `is_recipient(s1, s1.presents[p_id], actor)`,
///    `export_user_data(s1, actor) == export_user_data(s2, actor)` (GDPR export can NEVER
///    reveal who is buying your personal OR family/subgroup gifts!).
pub proof fn lemma_data_export_preserves_recipient_blindness(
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
        // 1. Every wish in `my_wishes` (personal AND subgroup) is completely blinded
        forall|q_id: PresentId|
            #[trigger] export_user_data(s1, actor).my_wishes.contains_key(q_id) ==> {
                let view = export_user_data(s1, actor).my_wishes[q_id];
                view.claimed_by.is_none() && !view.purchased
            },
        // 2. `p_id` itself is included in `my_wishes` (both personal and subgroup) and blinded
        export_user_data(s1, actor).my_wishes.contains_key(p_id),
        export_user_data(s1, actor).my_wishes[p_id].claimed_by.is_none(),
        !export_user_data(s1, actor).my_wishes[p_id].purchased,
        // 3. Observational Non-Interference: full export is byte-for-byte identical
        export_user_data(s1, actor) == export_user_data(s2, actor),
{
    lemma_recipient_is_group_member(s1, p_id, actor);
    assert(is_recipient(s2, s2.presents[p_id], actor));
    lemma_recipient_is_group_member(s2, p_id, actor);

    let e1 = export_user_data(s1, actor);
    let e2 = export_user_data(s2, actor);

    assert(e1.owner == e2.owner);
    assert(e1.consent == e2.consent);
    assert(e1.private_budgets =~= e2.private_budgets);

    // Buying commitments are identical because by `wf`, a recipient of `p_id`
    // can NEVER hold a claim on `p_id` in either `s1` or `s2`.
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
    assert(e1.buying_commitments =~= e2.buying_commitments) by {
        assert forall|q_id: PresentId|
            e1.buying_commitments.contains_key(q_id) == e2.buying_commitments.contains_key(q_id)
        by {
            if q_id != p_id && s1.presents.contains_key(q_id) {
                assert(s1.presents[q_id] == s2.presents[q_id]);
            }
        }
        assert forall|q_id: PresentId| e1.buying_commitments.contains_key(q_id) implies
            e1.buying_commitments[q_id] == e2.buying_commitments[q_id]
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

#[derive(Clone)]
pub struct ExecGroup {
    pub id: GroupId,
    pub members: Vec<UserId>,
}

impl View for ExecGroup {
    type V = Group;

    open spec fn view(&self) -> Group {
        Group {
            id: self.id,
            members: self.members@.to_set(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecManagedPerson {
    pub id: ManagedPersonId,
    pub group_id: GroupId,
    pub created_by: UserId,
    pub is_minor: bool,
    pub guardian_confirmed: bool,
    pub has_email: bool,
}

impl View for ExecManagedPerson {
    type V = ManagedPerson;

    open spec fn view(&self) -> ManagedPerson {
        ManagedPerson {
            id: self.id,
            group_id: self.group_id,
            created_by: self.created_by,
            is_minor: self.is_minor,
            guardian_confirmed: self.guardian_confirmed,
            has_email: self.has_email,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecConsentRecord {
    pub owner: UserId,
    pub policy_version: u64,
    pub essential: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_honored: bool,
}

impl View for ExecConsentRecord {
    type V = ConsentRecord;

    open spec fn view(&self) -> ConsentRecord {
        ConsentRecord {
            owner: self.owner,
            policy_version: self.policy_version as nat,
            essential: self.essential,
            preferences: self.preferences,
            external_media: self.external_media,
            gpc_honored: self.gpc_honored,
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

pub open spec fn unique_group_ids(gs: Seq<ExecGroup>) -> bool {
    forall|i: int, j: int|
        0 <= i < gs.len() && 0 <= j < gs.len() && i != j ==> gs[i].id != gs[j].id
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

pub open spec fn unique_consent_owners(cs: Seq<ExecConsentRecord>) -> bool {
    forall|i: int, j: int|
        0 <= i < cs.len() && 0 <= j < cs.len() && i != j ==> cs[i].owner != cs[j].owner
}

pub open spec fn unique_export_budget_groups(bs: Seq<ExecBudgetRecord>) -> bool {
    forall|i: int, j: int|
        0 <= i < bs.len() && 0 <= j < bs.len() && i != j ==> bs[i].group_id != bs[j].group_id
}

pub open spec fn unique_present_view_ids(vs: Seq<ExecPresentView>) -> bool {
    forall|i: int, j: int|
        0 <= i < vs.len() && 0 <= j < vs.len() && i != j ==> vs[i].id != vs[j].id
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

pub open spec fn consents_to_map(cs: Seq<ExecConsentRecord>) -> Map<UserId, ConsentRecord>
    decreases cs.len(),
{
    if cs.len() == 0 {
        Map::empty()
    } else {
        consents_to_map(cs.drop_last()).insert(cs.last().owner, cs.last()@)
    }
}

pub open spec fn export_budgets_to_map(bs: Seq<ExecBudgetRecord>) -> Map<GroupId, BudgetPlan>
    decreases bs.len(),
{
    if bs.len() == 0 {
        Map::empty()
    } else {
        export_budgets_to_map(bs.drop_last()).insert(bs.last().group_id, bs.last()@)
    }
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

pub struct ExecUserDataExportView {
    pub owner: UserId,
    pub consent: Option<ExecConsentRecord>,
    pub private_budgets: Vec<ExecBudgetRecord>,
    pub buying_commitments: Vec<ExecPresentView>,
    pub my_wishes: Vec<ExecPresentView>,
}

impl View for ExecUserDataExportView {
    type V = UserDataExportView;

    open spec fn view(&self) -> UserDataExportView {
        UserDataExportView {
            owner: self.owner,
            consent: match self.consent {
                Some(c) => Some(c@),
                None => None,
            },
            private_budgets: export_budgets_to_map(self.private_budgets@),
            buying_commitments: present_views_to_map(self.buying_commitments@),
            my_wishes: present_views_to_map(self.my_wishes@),
        }
    }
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

proof fn lemma_consents_to_map_lookup(cs: Seq<ExecConsentRecord>, owner: UserId)
    requires
        unique_consent_owners(cs),
    ensures
        consents_to_map(cs).contains_key(owner)
            == (exists|i: int| 0 <= i < cs.len() && cs[i].owner == owner),
        forall|i: int|
            0 <= i < cs.len() && cs[i].owner == owner
                ==> consents_to_map(cs).contains_key(owner)
                    && consents_to_map(cs)[owner] == cs[i]@,
    decreases cs.len(),
{
    if cs.len() > 0 {
        let prefix = cs.drop_last();
        let last = cs.last();
        assert(unique_consent_owners(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].owner != prefix[j].owner
            by {
                assert(prefix[i] == cs[i]);
                assert(prefix[j] == cs[j]);
            }
        }
        lemma_consents_to_map_lookup(prefix, owner);
        if last.owner == owner {
            assert(cs[cs.len() - 1].owner == owner);
            assert forall|i: int| 0 <= i < cs.len() && cs[i].owner == owner implies
                consents_to_map(cs)[owner] == cs[i]@
            by {
                if i != cs.len() - 1 {
                    assert(cs[i].owner != cs[cs.len() - 1].owner);
                }
            }
        } else {
            if exists|i: int| 0 <= i < cs.len() && cs[i].owner == owner {
                let i = choose|i: int| 0 <= i < cs.len() && cs[i].owner == owner;
                assert(i < prefix.len());
                assert(prefix[i] == cs[i]);
            }
            if consents_to_map(cs).contains_key(owner) {
                assert(consents_to_map(prefix).contains_key(owner));
                let i = choose|i: int| 0 <= i < prefix.len() && prefix[i].owner == owner;
                assert(cs[i] == prefix[i]);
            }
        }
    }
}

proof fn lemma_consents_to_map_update(
    cs: Seq<ExecConsentRecord>,
    idx: int,
    new_c: ExecConsentRecord,
)
    requires
        unique_consent_owners(cs),
        0 <= idx < cs.len(),
        new_c.owner == cs[idx].owner,
    ensures
        unique_consent_owners(cs.update(idx, new_c)),
        consents_to_map(cs.update(idx, new_c))
            =~= consents_to_map(cs).insert(new_c.owner, new_c@),
{
    let cs2 = cs.update(idx, new_c);
    assert(unique_consent_owners(cs2)) by {
        assert forall|i: int, j: int|
            0 <= i < cs2.len() && 0 <= j < cs2.len() && i != j
            implies cs2[i].owner != cs2[j].owner
        by {
            assert(cs2[i].owner == cs[i].owner);
            assert(cs2[j].owner == cs[j].owner);
        }
    }
    let m1 = consents_to_map(cs2);
    let m2 = consents_to_map(cs).insert(new_c.owner, new_c@);
    assert(m1.dom() =~= m2.dom()) by {
        assert forall|k: UserId| m1.contains_key(k) == m2.contains_key(k) by {
            lemma_consents_to_map_lookup(cs, k);
            lemma_consents_to_map_lookup(cs2, k);
            if k == new_c.owner {
                assert(cs2[idx].owner == k);
                assert(cs[idx].owner == k);
            } else {
                if exists|i: int| 0 <= i < cs.len() && cs[i].owner == k {
                    let i = choose|i: int| 0 <= i < cs.len() && cs[i].owner == k;
                    assert(i != idx);
                    assert(cs2[i] == cs[i]);
                }
                if exists|i: int| 0 <= i < cs2.len() && cs2[i].owner == k {
                    let i = choose|i: int| 0 <= i < cs2.len() && cs2[i].owner == k;
                    assert(i != idx);
                    assert(cs[i] == cs2[i]);
                }
            }
        }
    }
    assert forall|k: UserId| m1.contains_key(k) implies m1[k] == m2[k] by {
        lemma_consents_to_map_lookup(cs, k);
        lemma_consents_to_map_lookup(cs2, k);
        if k == new_c.owner {
            assert(cs2[idx].owner == k);
            assert(cs[idx].owner == k);
        } else {
            let i = choose|i: int| 0 <= i < cs2.len() && cs2[i].owner == k;
            assert(i != idx);
            assert(cs[i] == cs2[i]);
        }
    }
    assert(m1 =~= m2);
}

proof fn lemma_export_budgets_to_map_lookup(bs: Seq<ExecBudgetRecord>, g_id: GroupId)
    requires
        unique_export_budget_groups(bs),
    ensures
        export_budgets_to_map(bs).contains_key(g_id)
            == (exists|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id),
        forall|i: int|
            0 <= i < bs.len() && bs[i].group_id == g_id
                ==> export_budgets_to_map(bs).contains_key(g_id)
                    && export_budgets_to_map(bs)[g_id] == bs[i]@,
    decreases bs.len(),
{
    if bs.len() > 0 {
        let prefix = bs.drop_last();
        let last = bs.last();
        assert(unique_export_budget_groups(prefix)) by {
            assert forall|i: int, j: int|
                0 <= i < prefix.len() && 0 <= j < prefix.len() && i != j
                implies prefix[i].group_id != prefix[j].group_id
            by {
                assert(prefix[i] == bs[i]);
                assert(prefix[j] == bs[j]);
            }
        }
        lemma_export_budgets_to_map_lookup(prefix, g_id);
        if last.group_id == g_id {
            assert(bs[bs.len() - 1].group_id == g_id);
            assert forall|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id implies
                export_budgets_to_map(bs)[g_id] == bs[i]@
            by {
                if i != bs.len() - 1 {
                    assert(bs[i].group_id != bs[bs.len() - 1].group_id);
                }
            }
        } else {
            if exists|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id {
                let i = choose|i: int| 0 <= i < bs.len() && bs[i].group_id == g_id;
                assert(i < prefix.len());
                assert(prefix[i] == bs[i]);
            }
            if export_budgets_to_map(bs).contains_key(g_id) {
                assert(export_budgets_to_map(prefix).contains_key(g_id));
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
            == (exists|i: int| 0 <= i < vs.len() && vs[i].id == p_id),
        forall|i: int|
            0 <= i < vs.len() && vs[i].id == p_id
                ==> present_views_to_map(vs).contains_key(p_id)
                    && present_views_to_map(vs)[p_id] == vs[i]@,
    decreases vs.len(),
{
    if vs.len() > 0 {
        let prefix = vs.drop_last();
        let last = vs.last();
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
        if last.id == p_id {
            assert(vs[vs.len() - 1].id == p_id);
            assert forall|i: int| 0 <= i < vs.len() && vs[i].id == p_id implies
                present_views_to_map(vs)[p_id] == vs[i]@
            by {
                if i != vs.len() - 1 {
                    assert(vs[i].id != vs[vs.len() - 1].id);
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

/// Concrete executable state machine for the generalized gift-matching protocol.
pub struct ExecSystemState {
    pub groups: Vec<ExecGroup>,
    pub managed_persons: Vec<ExecManagedPerson>,
    pub subgroups: Vec<ExecSubgroup>,
    pub presents: Vec<ExecPresent>,
    pub budgets: Vec<ExecBudgetRecord>,
    pub consents: Vec<ExecConsentRecord>,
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
            consents: consents_to_map(self.consents@),
        }
    }
}

impl ExecSystemState {
    /// Concrete representation invariant + abstract protocol invariant `wf(self@)`.
    pub open spec fn exec_wf(&self) -> bool {
        &&& unique_group_ids(self.groups@)
        &&& unique_managed_person_ids(self.managed_persons@)
        &&& unique_subgroup_ids(self.subgroups@)
        &&& unique_present_ids(self.presents@)
        &&& unique_budget_keys(self.budgets@)
        &&& unique_consent_owners(self.consents@)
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
            consents: Vec::new(),
        };
        proof {
            lemma_init_state_wf();
        }
        res
    }

    fn vec_remove_u64(v: &Vec<u64>, target: u64) -> (res: Vec<u64>)
        ensures
            res@.to_set() =~= v@.to_set().remove(target),
    {
        let mut out: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        while i < v.len()
            invariant
                0 <= i <= v.len(),
                forall|k: int| 0 <= k < out@.len() ==> out@[k] != target
                    && (exists|j: int| 0 <= j < i && v@[j] == out@[k]),
                forall|j: int| 0 <= j < i && v@[j] != target
                    ==> (exists|k: int| 0 <= k < out@.len() && out@[k] == v@[j]),
            decreases v.len() - i,
        {
            let elem = v[i];
            if elem != target {
                let ghost old_out = out@;
                out.push(elem);
                proof {
                    assert forall|j: int| 0 <= j < i + 1 && v@[j] != target implies
                        exists|k: int| 0 <= k < out@.len() && out@[k] == v@[j]
                    by {
                        if j < i {
                            let k = choose|k: int| 0 <= k < old_out.len() && old_out[k] == v@[j];
                            assert(out@[k] == old_out[k]);
                        } else {
                            assert(out@[old_out.len() as int] == elem);
                        }
                    }
                }
            }
            i += 1;
        }
        proof {
            assert forall|x: u64|
                out@.to_set().contains(x) == v@.to_set().remove(target).contains(x)
            by {
                if out@.to_set().contains(x) {
                    let k = choose|k: int| 0 <= k < out@.len() && out@[k] == x;
                    assert(x != target);
                    let j = choose|j: int| 0 <= j < v@.len() && v@[j] == x;
                    assert(v@[j] == x);
                    assert(v@.to_set().contains(x));
                }
                if v@.to_set().remove(target).contains(x) {
                    assert(x != target);
                    assert(v@.to_set().contains(x));
                    let j = choose|j: int| 0 <= j < v@.len() && v@[j] == x;
                    let k = choose|k: int| 0 <= k < out@.len() && out@[k] == v@[j];
                    assert(out@[k] == x);
                }
            }
        }
        out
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
            RecipientTarget::AccountUser(u) => actor == u,
            RecipientTarget::ManagedPerson(_) => true,
            RecipientTarget::Subgroup(_) => {
                self.is_recipient_exec(p, actor) || actor == p.created_by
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
        let new_group = ExecGroup { id: group_id, members };
        let ghost old_gs = self.groups@;
        self.groups.push(new_group);
        proof {
            lemma_seq_push_to_set(Seq::<UserId>::empty(), creator);
            assert(Seq::<UserId>::empty().to_set() =~= Set::<UserId>::empty());
            assert(self.groups@.last().members@ =~= Seq::<UserId>::empty().push(creator));
            assert(self.groups@.drop_last() =~= old_gs);
            assert(self.groups@.last()@ == Group {
                id: group_id,
                members: Set::empty().insert(creator),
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
            assert(self@.groups =~= join_group(old(self)@, group_id, user).unwrap().groups);
            assert(self@ == join_group(old(self)@, group_id, user).unwrap());
            lemma_join_group_preserves_wf(old(self)@, group_id, user);
        }
        Ok(())
    }

    /// Executable checked `create_managed_person` (enforcing GDPR Art. 8 / US COPPA).
    pub fn create_managed_person(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        guardian_confirmed: bool,
        has_email: bool,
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
                        guardian_confirmed,
                        has_email,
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
                        guardian_confirmed,
                        has_email,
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
        if is_minor && (!guardian_confirmed || has_email) {
            return Err(ProtocolError::MinorPolicyViolation);
        }
        let mp = ExecManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
            is_minor,
            guardian_confirmed,
            has_email,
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
                guardian_confirmed,
                has_email,
            ).unwrap());
            lemma_create_managed_person_preserves_wf(
                old(self)@,
                actor,
                group_id,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            );
        }
        Ok(())
    }

    /// Executable checked `update_managed_person` (enforcing GDPR Art. 8 / US COPPA).
    pub fn update_managed_person(
        &mut self,
        actor: UserId,
        mp_id: ManagedPersonId,
        is_minor: bool,
        guardian_confirmed: bool,
        has_email: bool,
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
                        guardian_confirmed,
                        has_email,
                    )
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == update_managed_person(
                        old(self)@,
                        actor,
                        mp_id,
                        is_minor,
                        guardian_confirmed,
                        has_email,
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
        if is_minor && (!guardian_confirmed || has_email) {
            return Err(ProtocolError::MinorPolicyViolation);
        }
        let new_mp = ExecManagedPerson {
            id: old_mp.id,
            group_id: old_mp.group_id,
            created_by: old_mp.created_by,
            is_minor,
            guardian_confirmed,
            has_email,
        };
        let ghost old_mps = self.managed_persons@;
        self.managed_persons.set(mp_idx, new_mp);
        proof {
            lemma_managed_persons_to_map_update(old_mps, mp_idx as int, new_mp);
            assert(self@.managed_persons =~= old(self)@.managed_persons.insert(mp_id, new_mp@));
            assert(self@ == update_managed_person(
                old(self)@,
                actor,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
            ).unwrap());
            lemma_update_managed_person_preserves_wf(
                old(self)@,
                actor,
                mp_id,
                is_minor,
                guardian_confirmed,
                has_email,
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

    fn find_consent_idx(&self, owner: UserId) -> (res: Option<usize>)
        requires
            unique_consent_owners(self.consents@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.consents@.len()
                    &&& self.consents@[idx as int].owner == owner
                    &&& self@.consents.contains_key(owner)
                    &&& self@.consents[owner] == self.consents@[idx as int]@
                }
                None => !self@.consents.contains_key(owner),
            },
    {
        let mut i: usize = 0;
        while i < self.consents.len()
            invariant
                0 <= i <= self.consents.len(),
                unique_consent_owners(self.consents@),
                forall|j: int| 0 <= j < i ==> self.consents@[j].owner != owner,
            decreases self.consents.len() - i,
        {
            if self.consents[i].owner == owner {
                proof {
                    lemma_consents_to_map_lookup(self.consents@, owner);
                }
                return Some(i);
            }
            i += 1;
        }
        proof {
            lemma_consents_to_map_lookup(self.consents@, owner);
        }
        None
    }

    /// Executable checked `view_consent` enforcing strict owner-only privacy.
    pub fn view_consent(
        &self,
        owner: UserId,
        viewer: UserId,
    ) -> (res: Option<ExecConsentRecord>)
        requires
            self.exec_wf(),
        ensures
            match res {
                Some(c) => {
                    &&& viewer == owner
                    &&& view_consent(self@, owner, viewer) == Some(c@)
                }
                None => view_consent(self@, owner, viewer).is_none(),
            },
    {
        if viewer != owner {
            return None;
        }
        match self.find_consent_idx(owner) {
            Some(idx) => Some(self.consents[idx]),
            None => None,
        }
    }

    /// Executable checked `record_consent` enforcing `essential == true` and GPC opt-out
    /// with optional `explicit_override` (1-to-1 with production `resolve_consent`).
    pub fn record_consent(
        &mut self,
        actor: UserId,
        policy_version: u64,
        req_prefs: bool,
        req_ext_media: bool,
        gpc_active: bool,
        explicit_override: bool,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            res == Ok(()),
            Ok(final(self)@) == record_consent(
                old(self)@,
                actor,
                policy_version as nat,
                req_prefs,
                req_ext_media,
                gpc_active,
                explicit_override,
            ),
    {
        let rec = if gpc_active && !explicit_override {
            ExecConsentRecord {
                owner: actor,
                policy_version,
                essential: true,
                preferences: false,
                external_media: false,
                gpc_honored: true,
            }
        } else {
            ExecConsentRecord {
                owner: actor,
                policy_version,
                essential: true,
                preferences: req_prefs,
                external_media: req_ext_media,
                gpc_honored: gpc_active && !req_prefs && !req_ext_media,
            }
        };
        let ghost old_cs = self.consents@;
        match self.find_consent_idx(actor) {
            Some(idx) => {
                self.consents.set(idx, rec);
                proof {
                    lemma_consents_to_map_update(old_cs, idx as int, rec);
                    assert(self@.consents =~= old(self)@.consents.insert(actor, rec@));
                    assert(self@ == record_consent(
                        old(self)@,
                        actor,
                        policy_version as nat,
                        req_prefs,
                        req_ext_media,
                        gpc_active,
                        explicit_override,
                    ).unwrap());
                    lemma_record_consent_preserves_wf(
                        old(self)@,
                        actor,
                        policy_version as nat,
                        req_prefs,
                        req_ext_media,
                        gpc_active,
                        explicit_override,
                    );
                }
            }
            None => {
                self.consents.push(rec);
                proof {
                    assert(self.consents@.drop_last() =~= old_cs);
                    assert(unique_consent_owners(self.consents@)) by {
                        assert forall|i: int, j: int|
                            0 <= i < self.consents@.len()
                                && 0 <= j < self.consents@.len()
                                && i != j
                            implies self.consents@[i].owner != self.consents@[j].owner
                        by {
                            if i < old_cs.len() && j < old_cs.len() {
                                assert(old_cs[i].owner != old_cs[j].owner);
                            } else if i < old_cs.len() {
                                lemma_consents_to_map_lookup(old_cs, actor);
                                assert(old_cs[i].owner != actor);
                            } else {
                                lemma_consents_to_map_lookup(old_cs, actor);
                                assert(old_cs[j].owner != actor);
                            }
                        }
                    }
                    assert(self@.consents =~= old(self)@.consents.insert(actor, rec@));
                    assert(self@ == record_consent(
                        old(self)@,
                        actor,
                        policy_version as nat,
                        req_prefs,
                        req_ext_media,
                        gpc_active,
                        explicit_override,
                    ).unwrap());
                    lemma_record_consent_preserves_wf(
                        old(self)@,
                        actor,
                        policy_version as nat,
                        req_prefs,
                        req_ext_media,
                        gpc_active,
                        explicit_override,
                    );
                }
            }
        }
        Ok(())
    }

    /// Executable checked GDPR Art. 15 & Art. 20 user data export.
    /// Statically refines `export_user_data(self@, actor)` and guarantees every wish
    /// in `my_wishes` (personal AND subgroup) has `claimed_by.is_none() && !purchased`.
    pub fn export_user_data(&self, actor: UserId) -> (res: ExecUserDataExportView)
        requires
            self.exec_wf(),
        ensures
            res@ == export_user_data(self@, actor),
            forall|i: int| 0 <= i < res.my_wishes@.len() ==> {
                res.my_wishes@[i].claimed_by.is_none() && !res.my_wishes@[i].purchased
            },
            forall|i: int| 0 <= i < res.buying_commitments@.len() ==> {
                res.buying_commitments@[i].claimed_by == Some(actor)
            },
    {
        let consent = self.view_consent(actor, actor);

        // Collect private budgets owned by `actor`.
        let mut private_budgets: Vec<ExecBudgetRecord> = Vec::new();
        let mut bi: usize = 0;
        while bi < self.budgets.len()
            invariant
                self.exec_wf(),
                0 <= bi <= self.budgets.len(),
                unique_export_budget_groups(private_budgets@),
                forall|k: int| 0 <= k < private_budgets@.len() ==> {
                    &&& private_budgets@[k].owner == actor
                    &&& view_budget(self@, private_budgets@[k].group_id, actor, actor)
                        == Some(private_budgets@[k]@)
                    &&& exists|j: int| 0 <= j < bi
                        && self.budgets@[j].owner == actor
                        && self.budgets@[j].group_id == private_budgets@[k].group_id
                },
                forall|j: int| 0 <= j < bi && self.budgets@[j].owner == actor ==> {
                    exists|k: int| 0 <= k < private_budgets@.len()
                        && private_budgets@[k].group_id == self.budgets@[j].group_id
                        && private_budgets@[k]@ == self.budgets@[j]@
                },
            decreases self.budgets.len() - bi,
        {
            if self.budgets[bi].owner == actor {
                let b_clone = self.budgets[bi].clone();
                let ghost old_pb = private_budgets@;
                proof {
                    lemma_budgets_to_map_lookup(self.budgets@, (b_clone.group_id, actor));
                    assert(self@.budgets.contains_key((b_clone.group_id, actor)));
                    assert(self@.budgets[(b_clone.group_id, actor)] == b_clone@);
                    assert(self@.groups.contains_key(b_clone.group_id));
                    assert(self@.groups[b_clone.group_id].members.contains(actor));
                    assert(view_budget(self@, b_clone.group_id, actor, actor) == Some(b_clone@));
                }
                private_budgets.push(b_clone);
                proof {
                    assert(unique_export_budget_groups(private_budgets@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < private_budgets@.len()
                                && 0 <= y < private_budgets@.len()
                                && x != y
                            implies private_budgets@[x].group_id != private_budgets@[y].group_id
                        by {
                            if x < old_pb.len() && y < old_pb.len() {
                                assert(old_pb[x].group_id != old_pb[y].group_id);
                            } else if x < old_pb.len() {
                                let j = choose|j: int| 0 <= j < bi
                                    && self.budgets@[j].owner == actor
                                    && self.budgets@[j].group_id == old_pb[x].group_id;
                                assert(j != bi as int);
                                assert((self.budgets@[j].group_id, self.budgets@[j].owner)
                                    != (self.budgets@[bi as int].group_id, self.budgets@[bi as int].owner));
                            } else {
                                let j = choose|j: int| 0 <= j < bi
                                    && self.budgets@[j].owner == actor
                                    && self.budgets@[j].group_id == old_pb[y].group_id;
                                assert(j != bi as int);
                                assert((self.budgets@[j].group_id, self.budgets@[j].owner)
                                    != (self.budgets@[bi as int].group_id, self.budgets@[bi as int].owner));
                            }
                        }
                    }
                    assert forall|j: int| 0 <= j < bi + 1 && self.budgets@[j].owner == actor implies
                        exists|k: int| 0 <= k < private_budgets@.len()
                            && private_budgets@[k].group_id == self.budgets@[j].group_id
                            && private_budgets@[k]@ == self.budgets@[j]@
                    by {
                        if j < bi {
                            let k = choose|k: int| 0 <= k < old_pb.len()
                                && old_pb[k].group_id == self.budgets@[j].group_id
                                && old_pb[k]@ == self.budgets@[j]@;
                            assert(private_budgets@[k] == old_pb[k]);
                        } else {
                            assert(private_budgets@[old_pb.len() as int] == b_clone);
                        }
                    }
                }
            }
            bi += 1;
        }

        // Collect buying commitments (gifts `actor` claimed) and `my_wishes` (personal + subgroup).
        let mut buying_commitments: Vec<ExecPresentView> = Vec::new();
        let mut my_wishes: Vec<ExecPresentView> = Vec::new();
        let mut pi: usize = 0;
        while pi < self.presents.len()
            invariant
                self.exec_wf(),
                0 <= pi <= self.presents.len(),
                unique_present_view_ids(buying_commitments@),
                unique_present_view_ids(my_wishes@),
                forall|k: int| 0 <= k < buying_commitments@.len() ==> {
                    &&& self@.presents.contains_key((#[trigger] buying_commitments@[k]).id)
                    &&& self@.presents[buying_commitments@[k].id].claimed_by == Some(actor)
                    &&& project_present(self@, buying_commitments@[k].id, actor)
                        == Some(buying_commitments@[k]@)
                    &&& buying_commitments@[k].claimed_by == Some(actor)
                    &&& exists|j: int| 0 <= j < pi && self.presents@[j].id == buying_commitments@[k].id
                },
                forall|j: int| 0 <= j < pi && (#[trigger] self.presents@[j]).claimed_by == Some(actor) ==> {
                    exists|k: int| 0 <= k < buying_commitments@.len()
                        && buying_commitments@[k].id == self.presents@[j].id
                        && project_present(self@, self.presents@[j].id, actor)
                            == Some(buying_commitments@[k]@)
                },
                forall|k: int| 0 <= k < my_wishes@.len() ==> {
                    &&& self@.presents.contains_key((#[trigger] my_wishes@[k]).id)
                    &&& is_recipient(self@, self@.presents[my_wishes@[k].id], actor)
                    &&& project_present(self@, my_wishes@[k].id, actor) == Some(my_wishes@[k]@)
                    &&& my_wishes@[k].claimed_by.is_none()
                    &&& !my_wishes@[k].purchased
                    &&& exists|j: int| 0 <= j < pi && self.presents@[j].id == my_wishes@[k].id
                },
                forall|j: int| 0 <= j < pi && is_recipient(self@, (#[trigger] self.presents@[j])@, actor) ==> {
                    exists|k: int| 0 <= k < my_wishes@.len()
                        && my_wishes@[k].id == self.presents@[j].id
                        && project_present(self@, self.presents@[j].id, actor)
                            == Some(my_wishes@[k]@)
                },
            decreases self.presents.len() - pi,
        {
            let p = self.presents[pi];
            proof {
                lemma_presents_to_map_lookup(self.presents@, p.id);
            }
            if p.claimed_by == Some(actor) {
                let view_opt = self.project_present(p.id, actor);
                proof {
                    assert(self@.presents.contains_key(p.id));
                    assert(self@.presents[p.id] == p@);
                    assert(self@.groups.contains_key(p.group_id));
                    assert(self@.groups[p.group_id].members.contains(actor));
                    assert(!is_recipient(self@, p@, actor));
                    assert(project_present(self@, p.id, actor).is_some());
                }
                let view = match view_opt {
                    Some(v) => v,
                    None => {
                        proof { assert(false); }
                        ExecPresentView {
                            id: p.id,
                            target: p.target,
                            created_by: p.created_by,
                            content_id: p.content_id,
                            price_cents: p.price_cents,
                            claimed_by: Some(actor),
                            purchased: p.purchased,
                        }
                    }
                };
                let ghost old_bc = buying_commitments@;
                buying_commitments.push(view);
                proof {
                    assert(unique_present_view_ids(buying_commitments@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < buying_commitments@.len()
                                && 0 <= y < buying_commitments@.len()
                                && x != y
                            implies buying_commitments@[x].id != buying_commitments@[y].id
                        by {
                            if x < old_bc.len() && y < old_bc.len() {
                                assert(old_bc[x].id != old_bc[y].id);
                            } else if x < old_bc.len() {
                                let j = choose|j: int| 0 <= j < pi && self.presents@[j].id == old_bc[x].id;
                                assert(j != pi as int);
                                assert(self.presents@[j].id != self.presents@[pi as int].id);
                            } else {
                                let j = choose|j: int| 0 <= j < pi && self.presents@[j].id == old_bc[y].id;
                                assert(j != pi as int);
                                assert(self.presents@[j].id != self.presents@[pi as int].id);
                            }
                        }
                    }
                    assert forall|j: int| 0 <= j < pi + 1 && self.presents@[j].claimed_by == Some(actor) implies
                        exists|k: int| 0 <= k < buying_commitments@.len()
                            && buying_commitments@[k].id == self.presents@[j].id
                            && project_present(self@, self.presents@[j].id, actor)
                                == Some(buying_commitments@[k]@)
                    by {
                        if j < pi {
                            let k = choose|k: int| 0 <= k < old_bc.len()
                                && old_bc[k].id == self.presents@[j].id
                                && project_present(self@, self.presents@[j].id, actor)
                                    == Some(old_bc[k]@);
                            assert(buying_commitments@[k] == old_bc[k]);
                        } else {
                            assert(buying_commitments@[old_bc.len() as int] == view);
                        }
                    }
                }
            }
            if self.is_recipient_exec(p, actor) {
                let view_opt = self.project_present(p.id, actor);
                proof {
                    lemma_recipient_is_group_member(self@, p.id, actor);
                    assert(project_present(self@, p.id, actor).is_some());
                }
                let view = match view_opt {
                    Some(v) => v,
                    None => {
                        proof { assert(false); }
                        ExecPresentView {
                            id: p.id,
                            target: p.target,
                            created_by: p.created_by,
                            content_id: p.content_id,
                            price_cents: p.price_cents,
                            claimed_by: None,
                            purchased: false,
                        }
                    }
                };
                let ghost old_mw = my_wishes@;
                my_wishes.push(view);
                proof {
                    assert(unique_present_view_ids(my_wishes@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < my_wishes@.len()
                                && 0 <= y < my_wishes@.len()
                                && x != y
                            implies my_wishes@[x].id != my_wishes@[y].id
                        by {
                            if x < old_mw.len() && y < old_mw.len() {
                                assert(old_mw[x].id != old_mw[y].id);
                            } else if x < old_mw.len() {
                                let j = choose|j: int| 0 <= j < pi && self.presents@[j].id == old_mw[x].id;
                                assert(j != pi as int);
                                assert(self.presents@[j].id != self.presents@[pi as int].id);
                            } else {
                                let j = choose|j: int| 0 <= j < pi && self.presents@[j].id == old_mw[y].id;
                                assert(j != pi as int);
                                assert(self.presents@[j].id != self.presents@[pi as int].id);
                            }
                        }
                    }
                    assert forall|j: int| 0 <= j < pi + 1 && is_recipient(self@, self.presents@[j]@, actor) implies
                        exists|k: int| 0 <= k < my_wishes@.len()
                            && my_wishes@[k].id == self.presents@[j].id
                            && project_present(self@, self.presents@[j].id, actor)
                                == Some(my_wishes@[k]@)
                    by {
                        if j < pi {
                            let k = choose|k: int| 0 <= k < old_mw.len()
                                && old_mw[k].id == self.presents@[j].id
                                && project_present(self@, self.presents@[j].id, actor)
                                    == Some(old_mw[k]@);
                            assert(my_wishes@[k] == old_mw[k]);
                        } else {
                            assert(my_wishes@[old_mw.len() as int] == view);
                        }
                    }
                }
            }
            pi += 1;
        }

        let res = ExecUserDataExportView {
            owner: actor,
            consent,
            private_budgets,
            buying_commitments,
            my_wishes,
        };
        proof {
            let spec_exp = export_user_data(self@, actor);
            assert(res@.owner == spec_exp.owner);
            assert(res@.consent == spec_exp.consent);

            // Prove `res@.private_budgets =~= spec_exp.private_budgets`
            assert(res@.private_budgets =~= spec_exp.private_budgets) by {
                assert forall|g_id: GroupId|
                    res@.private_budgets.contains_key(g_id)
                        == spec_exp.private_budgets.contains_key(g_id)
                by {
                    lemma_export_budgets_to_map_lookup(res.private_budgets@, g_id);
                    lemma_budgets_to_map_lookup(self.budgets@, (g_id, actor));
                    if res@.private_budgets.contains_key(g_id) {
                        let k = choose|k: int| 0 <= k < res.private_budgets@.len()
                            && res.private_budgets@[k].group_id == g_id;
                        assert(view_budget(self@, g_id, actor, actor).is_some());
                    }
                    if spec_exp.private_budgets.contains_key(g_id) {
                        assert(self@.budgets.contains_key((g_id, actor)));
                        let j = choose|j: int| 0 <= j < self.budgets@.len()
                            && (self.budgets@[j].group_id, self.budgets@[j].owner) == (g_id, actor);
                        assert(self.budgets@[j].owner == actor);
                        let k = choose|k: int| 0 <= k < res.private_budgets@.len()
                            && res.private_budgets@[k].group_id == self.budgets@[j].group_id
                            && res.private_budgets@[k]@ == self.budgets@[j]@;
                        assert(res.private_budgets@[k].group_id == g_id);
                    }
                }
                assert forall|g_id: GroupId| res@.private_budgets.contains_key(g_id) implies
                    res@.private_budgets[g_id] == spec_exp.private_budgets[g_id]
                by {
                    lemma_export_budgets_to_map_lookup(res.private_budgets@, g_id);
                    let k = choose|k: int| 0 <= k < res.private_budgets@.len()
                        && res.private_budgets@[k].group_id == g_id;
                    assert(view_budget(self@, g_id, actor, actor) == Some(res.private_budgets@[k]@));
                }
            }

            // Prove `res@.buying_commitments =~= spec_exp.buying_commitments`
            assert(res@.buying_commitments =~= spec_exp.buying_commitments) by {
                assert forall|p_id: PresentId|
                    res@.buying_commitments.contains_key(p_id)
                        == spec_exp.buying_commitments.contains_key(p_id)
                by {
                    lemma_present_views_to_map_lookup(res.buying_commitments@, p_id);
                    lemma_presents_to_map_lookup(self.presents@, p_id);
                    if res@.buying_commitments.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res.buying_commitments@.len()
                            && res.buying_commitments@[k].id == p_id;
                        assert(self@.presents.contains_key(p_id));
                        assert(self@.presents[p_id].claimed_by == Some(actor));
                        assert(project_present(self@, p_id, actor).is_some());
                    }
                    if spec_exp.buying_commitments.contains_key(p_id) {
                        let j = choose|j: int| 0 <= j < self.presents@.len()
                            && self.presents@[j].id == p_id;
                        assert(self.presents@[j].claimed_by == Some(actor));
                        let k = choose|k: int| 0 <= k < res.buying_commitments@.len()
                            && res.buying_commitments@[k].id == self.presents@[j].id
                            && project_present(self@, self.presents@[j].id, actor)
                                == Some(res.buying_commitments@[k]@);
                        assert(res.buying_commitments@[k].id == p_id);
                    }
                }
                assert forall|p_id: PresentId| res@.buying_commitments.contains_key(p_id) implies
                    res@.buying_commitments[p_id] == spec_exp.buying_commitments[p_id]
                by {
                    lemma_present_views_to_map_lookup(res.buying_commitments@, p_id);
                    let k = choose|k: int| 0 <= k < res.buying_commitments@.len()
                        && res.buying_commitments@[k].id == p_id;
                    assert(project_present(self@, p_id, actor) == Some(res.buying_commitments@[k]@));
                }
            }

            // Prove `res@.my_wishes =~= spec_exp.my_wishes`
            assert(res@.my_wishes =~= spec_exp.my_wishes) by {
                assert forall|p_id: PresentId|
                    res@.my_wishes.contains_key(p_id) == spec_exp.my_wishes.contains_key(p_id)
                by {
                    lemma_present_views_to_map_lookup(res.my_wishes@, p_id);
                    lemma_presents_to_map_lookup(self.presents@, p_id);
                    if res@.my_wishes.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < res.my_wishes@.len()
                            && res.my_wishes@[k].id == p_id;
                        assert(self@.presents.contains_key(p_id));
                        assert(is_recipient(self@, self@.presents[p_id], actor));
                        assert(project_present(self@, p_id, actor).is_some());
                    }
                    if spec_exp.my_wishes.contains_key(p_id) {
                        let j = choose|j: int| 0 <= j < self.presents@.len()
                            && self.presents@[j].id == p_id;
                        assert(is_recipient(self@, self.presents@[j]@, actor));
                        let k = choose|k: int| 0 <= k < res.my_wishes@.len()
                            && res.my_wishes@[k].id == self.presents@[j].id
                            && project_present(self@, self.presents@[j].id, actor)
                                == Some(res.my_wishes@[k]@);
                        assert(res.my_wishes@[k].id == p_id);
                    }
                }
                assert forall|p_id: PresentId| res@.my_wishes.contains_key(p_id) implies
                    res@.my_wishes[p_id] == spec_exp.my_wishes[p_id]
                by {
                    lemma_present_views_to_map_lookup(res.my_wishes@, p_id);
                    let k = choose|k: int| 0 <= k < res.my_wishes@.len()
                        && res.my_wishes@[k].id == p_id;
                    assert(project_present(self@, p_id, actor) == Some(res.my_wishes@[k]@));
                }
            }
            assert(res@ == spec_exp);
        }
        res
    }

    fn clone_budget_record(b: &ExecBudgetRecord) -> (res: ExecBudgetRecord)
        ensures
            res.group_id == b.group_id,
            res.owner == b.owner,
            res.total_budget == b.total_budget,
            res.subgroup_budgets@ =~= b.subgroup_budgets@,
            res@ == b@,
    {
        let mut sbs: Vec<ExecSubgroupBudgetEntry> = Vec::new();
        let mut i: usize = 0;
        while i < b.subgroup_budgets.len()
            invariant
                0 <= i <= b.subgroup_budgets.len(),
                sbs@.len() == i,
                forall|j: int| 0 <= j < i ==> sbs@[j] == b.subgroup_budgets@[j],
            decreases b.subgroup_budgets.len() - i,
        {
            sbs.push(b.subgroup_budgets[i]);
            i += 1;
        }
        ExecBudgetRecord {
            group_id: b.group_id,
            owner: b.owner,
            total_budget: b.total_budget,
            subgroup_budgets: sbs,
        }
    }

    fn erase_user_groups(groups: &Vec<ExecGroup>, actor: UserId) -> (res: Vec<ExecGroup>)
        requires
            unique_group_ids(groups@),
        ensures
            unique_group_ids(res@),
            groups_to_map(res@) =~= Map::new(
                groups_to_map(groups@).dom(),
                |g_id: GroupId| Group {
                    id: groups_to_map(groups@)[g_id].id,
                    members: groups_to_map(groups@)[g_id].members.remove(actor),
                },
            ),
    {
        let mut out: Vec<ExecGroup> = Vec::new();
        let mut i: usize = 0;
        while i < groups.len()
            invariant
                0 <= i <= groups.len(),
                unique_group_ids(groups@),
                out@.len() == i,
                forall|j: int| 0 <= j < i ==> {
                    &&& (#[trigger] out@[j]).id == groups@[j].id
                    &&& out@[j]@.members =~= groups@[j]@.members.remove(actor)
                },
            decreases groups.len() - i,
        {
            let g_id = groups[i].id;
            let filtered = Self::vec_remove_u64(&groups[i].members, actor);
            out.push(ExecGroup {
                id: g_id,
                members: filtered,
            });
            i += 1;
        }
        proof {
            assert(unique_group_ids(out@)) by {
                assert forall|x: int, y: int|
                    0 <= x < out@.len() && 0 <= y < out@.len() && x != y
                    implies out@[x].id != out@[y].id
                by {
                    assert(out@[x].id == groups@[x].id);
                    assert(out@[y].id == groups@[y].id);
                }
            }
            let m_old = groups_to_map(groups@);
            let m_new = groups_to_map(out@);
            let m_spec = Map::new(
                m_old.dom(),
                |g_id: GroupId| Group {
                    id: m_old[g_id].id,
                    members: m_old[g_id].members.remove(actor),
                },
            );
            assert(m_new.dom() =~= m_spec.dom()) by {
                assert forall|g_id: GroupId| m_new.contains_key(g_id) == m_spec.contains_key(g_id) by {
                    lemma_groups_to_map_lookup(groups@, g_id);
                    lemma_groups_to_map_lookup(out@, g_id);
                    if exists|k: int| 0 <= k < groups@.len() && groups@[k].id == g_id {
                        let k = choose|k: int| 0 <= k < groups@.len() && groups@[k].id == g_id;
                        assert(out@[k].id == g_id);
                    }
                    if exists|k: int| 0 <= k < out@.len() && out@[k].id == g_id {
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == g_id;
                        assert(groups@[k].id == g_id);
                    }
                }
            }
            assert forall|g_id: GroupId| m_new.contains_key(g_id) implies m_new[g_id] == m_spec[g_id] by {
                lemma_groups_to_map_lookup(groups@, g_id);
                lemma_groups_to_map_lookup(out@, g_id);
                let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == g_id;
                assert(groups@[k].id == g_id);
                assert(m_new[g_id] == out@[k]@);
                assert(m_old[g_id] == groups@[k]@);
            }
        }
        out
    }

    fn erase_user_subgroups(
        subgroups: &Vec<ExecSubgroup>,
        actor: UserId,
    ) -> (res: Vec<ExecSubgroup>)
        requires
            unique_subgroup_ids(subgroups@),
        ensures
            unique_subgroup_ids(res@),
            subgroups_to_map(res@) =~= Map::new(
                subgroups_to_map(subgroups@).dom(),
                |sg_id: SubgroupId| Subgroup {
                    id: subgroups_to_map(subgroups@)[sg_id].id,
                    group_id: subgroups_to_map(subgroups@)[sg_id].group_id,
                    account_members: subgroups_to_map(subgroups@)[sg_id]
                        .account_members
                        .remove(actor),
                    managed_members: subgroups_to_map(subgroups@)[sg_id].managed_members,
                },
            ),
    {
        let mut out: Vec<ExecSubgroup> = Vec::new();
        let mut i: usize = 0;
        while i < subgroups.len()
            invariant
                0 <= i <= subgroups.len(),
                unique_subgroup_ids(subgroups@),
                out@.len() == i,
                forall|j: int| 0 <= j < i ==> {
                    &&& (#[trigger] out@[j]).id == subgroups@[j].id
                    &&& out@[j].group_id == subgroups@[j].group_id
                    &&& out@[j]@.account_members =~= subgroups@[j]@.account_members.remove(actor)
                    &&& out@[j]@.managed_members == subgroups@[j]@.managed_members
                },
            decreases subgroups.len() - i,
        {
            let sg_id = subgroups[i].id;
            let sg_group_id = subgroups[i].group_id;
            let filtered_acc = Self::vec_remove_u64(&subgroups[i].account_members, actor);
            let managed_copy = subgroups[i].managed_members.clone();
            out.push(ExecSubgroup {
                id: sg_id,
                group_id: sg_group_id,
                account_members: filtered_acc,
                managed_members: managed_copy,
            });
            i += 1;
        }
        proof {
            assert(unique_subgroup_ids(out@)) by {
                assert forall|x: int, y: int|
                    0 <= x < out@.len() && 0 <= y < out@.len() && x != y
                    implies out@[x].id != out@[y].id
                by {
                    assert(out@[x].id == subgroups@[x].id);
                    assert(out@[y].id == subgroups@[y].id);
                }
            }
            let m_old = subgroups_to_map(subgroups@);
            let m_new = subgroups_to_map(out@);
            let m_spec = Map::new(
                m_old.dom(),
                |sg_id: SubgroupId| Subgroup {
                    id: m_old[sg_id].id,
                    group_id: m_old[sg_id].group_id,
                    account_members: m_old[sg_id].account_members.remove(actor),
                    managed_members: m_old[sg_id].managed_members,
                },
            );
            assert(m_new.dom() =~= m_spec.dom()) by {
                assert forall|sg_id: SubgroupId|
                    m_new.contains_key(sg_id) == m_spec.contains_key(sg_id)
                by {
                    lemma_subgroups_to_map_lookup(subgroups@, sg_id);
                    lemma_subgroups_to_map_lookup(out@, sg_id);
                    if exists|k: int| 0 <= k < subgroups@.len() && subgroups@[k].id == sg_id {
                        let k = choose|k: int| 0 <= k < subgroups@.len() && subgroups@[k].id == sg_id;
                        assert(out@[k].id == sg_id);
                    }
                    if exists|k: int| 0 <= k < out@.len() && out@[k].id == sg_id {
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == sg_id;
                        assert(subgroups@[k].id == sg_id);
                    }
                }
            }
            assert forall|sg_id: SubgroupId| m_new.contains_key(sg_id) implies
                m_new[sg_id] == m_spec[sg_id]
            by {
                lemma_subgroups_to_map_lookup(subgroups@, sg_id);
                lemma_subgroups_to_map_lookup(out@, sg_id);
                let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == sg_id;
                assert(subgroups@[k].id == sg_id);
                assert(m_new[sg_id] == out@[k]@);
                assert(m_old[sg_id] == subgroups@[k]@);
            }
        }
        out
    }

    pub open spec fn erase_present_spec(p: Present, actor: UserId) -> Present {
        if p.claimed_by == Some(actor) {
            Present {
                claimed_by: None,
                purchased: false,
                ..p
            }
        } else {
            p
        }
    }

    fn erase_user_presents(presents: &Vec<ExecPresent>, actor: UserId) -> (res: Vec<ExecPresent>)
        requires
            unique_present_ids(presents@),
        ensures
            unique_present_ids(res@),
            presents_to_map(res@) =~= Map::new(
                presents_to_map(presents@).dom().filter(
                    |p_id: PresentId|
                        presents_to_map(presents@)[p_id].target
                            != RecipientTarget::AccountUser(actor),
                ),
                |p_id: PresentId| {
                    let p = presents_to_map(presents@)[p_id];
                    if p.claimed_by == Some(actor) {
                        Present {
                            claimed_by: None,
                            purchased: false,
                            ..p
                        }
                    } else {
                        p
                    }
                },
            ),
    {
        let mut out: Vec<ExecPresent> = Vec::new();
        let ghost mut src_idx: Seq<int> = Seq::empty();
        let mut pi: usize = 0;
        while pi < presents.len()
            invariant
                0 <= pi <= presents.len(),
                unique_present_ids(presents@),
                unique_present_ids(out@),
                src_idx.len() == out@.len(),
                forall|k: int| 0 <= k < out@.len() ==> {
                    &&& 0 <= #[trigger] src_idx[k] < pi
                    &&& out@[k].id == presents@[src_idx[k]].id
                    &&& presents@[src_idx[k]].target != RecipientTarget::AccountUser(actor)
                    &&& out@[k]@ == Self::erase_present_spec(presents@[src_idx[k]]@, actor)
                },
                forall|j: int|
                    0 <= j < pi
                        && (#[trigger] presents@[j]).target != RecipientTarget::AccountUser(actor)
                        ==> exists|k: int| 0 <= k < out@.len() && out@[k].id == presents@[j].id,
            decreases presents.len() - pi,
        {
            let p = presents[pi];
            let is_actor_target = match p.target {
                RecipientTarget::AccountUser(u) => u == actor,
                RecipientTarget::ManagedPerson(_) => false,
                RecipientTarget::Subgroup(_) => false,
            };
            if !is_actor_target {
                let is_claimed_by_actor = match p.claimed_by {
                    Some(u) => u == actor,
                    None => false,
                };
                let p_new = if is_claimed_by_actor {
                    ExecPresent {
                        claimed_by: None,
                        purchased: false,
                        ..p
                    }
                } else {
                    p
                };
                let ghost old_out = out@;
                let ghost old_src = src_idx;
                out.push(p_new);
                proof {
                    src_idx = old_src.push(pi as int);
                    assert(p_new@ == Self::erase_present_spec(p@, actor));
                    assert(unique_present_ids(out@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < out@.len() && 0 <= y < out@.len() && x != y
                            implies out@[x].id != out@[y].id
                        by {
                            if x < old_out.len() && y < old_out.len() {
                                assert(old_out[x].id != old_out[y].id);
                            } else if x < old_out.len() {
                                let j = old_src[x];
                                assert(0 <= j < pi && presents@[j].id == old_out[x].id);
                                assert(j != pi as int);
                            } else {
                                let j = old_src[y];
                                assert(0 <= j < pi && presents@[j].id == old_out[y].id);
                                assert(j != pi as int);
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < out@.len() implies {
                        &&& 0 <= #[trigger] src_idx[k] < pi + 1
                        &&& out@[k].id == presents@[src_idx[k]].id
                        &&& presents@[src_idx[k]].target != RecipientTarget::AccountUser(actor)
                        &&& out@[k]@ == Self::erase_present_spec(presents@[src_idx[k]]@, actor)
                    } by {
                        if k < old_out.len() {
                            assert(src_idx[k] == old_src[k]);
                            assert(out@[k] == old_out[k]);
                        } else {
                            assert(src_idx[k] == pi as int);
                            assert(out@[k] == p_new);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < pi + 1
                            && (#[trigger] presents@[j]).target != RecipientTarget::AccountUser(actor)
                        implies exists|k: int| 0 <= k < out@.len() && out@[k].id == presents@[j].id
                    by {
                        if j < pi {
                            let k = choose|k: int| 0 <= k < old_out.len() && old_out[k].id == presents@[j].id;
                            assert(out@[k] == old_out[k]);
                        } else {
                            assert(out@[old_out.len() as int].id == presents@[pi as int].id);
                        }
                    }
                }
            } else {
                proof {
                    assert(presents@[pi as int].target == RecipientTarget::AccountUser(actor));
                }
            }
            pi += 1;
        }
        proof {
            let m_old = presents_to_map(presents@);
            let m_new = presents_to_map(out@);
            let m_spec = Map::new(
                m_old.dom().filter(
                    |p_id: PresentId| m_old[p_id].target != RecipientTarget::AccountUser(actor),
                ),
                |p_id: PresentId| {
                    let p = m_old[p_id];
                    if p.claimed_by == Some(actor) {
                        Present {
                            claimed_by: None,
                            purchased: false,
                            ..p
                        }
                    } else {
                        p
                    }
                },
            );
            assert(m_new.dom() =~= m_spec.dom()) by {
                assert forall|p_id: PresentId| m_new.contains_key(p_id) == m_spec.contains_key(p_id) by {
                    lemma_presents_to_map_lookup(presents@, p_id);
                    lemma_presents_to_map_lookup(out@, p_id);
                    if m_new.contains_key(p_id) {
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == p_id;
                        let j = src_idx[k];
                        assert(0 <= j < presents@.len());
                        assert(presents@[j].id == p_id);
                        assert(presents@[j].target != RecipientTarget::AccountUser(actor));
                        assert(m_old.contains_key(p_id));
                        assert(m_old[p_id] == presents@[j]@);
                    }
                    if m_spec.contains_key(p_id) {
                        let j = choose|j: int| 0 <= j < presents@.len() && presents@[j].id == p_id;
                        assert(m_old[p_id] == presents@[j]@);
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == presents@[j].id;
                        assert(out@[k].id == p_id);
                    }
                }
            }
            assert forall|p_id: PresentId| m_new.contains_key(p_id) implies m_new[p_id] == m_spec[p_id] by {
                lemma_presents_to_map_lookup(presents@, p_id);
                lemma_presents_to_map_lookup(out@, p_id);
                let k = choose|k: int| 0 <= k < out@.len() && out@[k].id == p_id;
                let j = src_idx[k];
                assert(0 <= j < presents@.len());
                assert(presents@[j].id == p_id);
                assert(m_old[p_id] == presents@[j]@);
                assert(out@[k]@ == Self::erase_present_spec(presents@[j]@, actor));
            }
        }
        out
    }

    fn erase_user_budgets(
        budgets: &Vec<ExecBudgetRecord>,
        actor: UserId,
    ) -> (res: Vec<ExecBudgetRecord>)
        requires
            unique_budget_keys(budgets@),
        ensures
            unique_budget_keys(res@),
            budgets_to_map(res@) =~= Map::new(
                budgets_to_map(budgets@).dom().filter(|key: (GroupId, UserId)| key.1 != actor),
                |key: (GroupId, UserId)| budgets_to_map(budgets@)[key],
            ),
    {
        let mut out: Vec<ExecBudgetRecord> = Vec::new();
        let mut bi: usize = 0;
        while bi < budgets.len()
            invariant
                0 <= bi <= budgets.len(),
                unique_budget_keys(budgets@),
                unique_budget_keys(out@),
                forall|k: int| 0 <= k < out@.len() ==> {
                    &&& (#[trigger] out@[k]).owner != actor
                    &&& exists|j: int| 0 <= j < bi
                        && budgets@[j].owner != actor
                        && out@[k].group_id == budgets@[j].group_id
                        && out@[k].owner == budgets@[j].owner
                        && out@[k]@ == budgets@[j]@
                },
                forall|j: int| 0 <= j < bi && (#[trigger] budgets@[j]).owner != actor ==> {
                    exists|k: int| 0 <= k < out@.len()
                        && out@[k].group_id == budgets@[j].group_id
                        && out@[k].owner == budgets@[j].owner
                },
            decreases budgets.len() - bi,
        {
            if budgets[bi].owner != actor {
                let b_copy = Self::clone_budget_record(&budgets[bi]);
                let ghost old_out = out@;
                out.push(b_copy);
                proof {
                    assert(unique_budget_keys(out@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < out@.len() && 0 <= y < out@.len() && x != y
                            implies (out@[x].group_id, out@[x].owner)
                                != (out@[y].group_id, out@[y].owner)
                        by {
                            if x < old_out.len() && y < old_out.len() {
                                assert((old_out[x].group_id, old_out[x].owner)
                                    != (old_out[y].group_id, old_out[y].owner));
                            } else if x < old_out.len() {
                                let j = choose|j: int| 0 <= j < bi
                                    && budgets@[j].owner != actor
                                    && old_out[x].group_id == budgets@[j].group_id
                                    && old_out[x].owner == budgets@[j].owner;
                                assert(j != bi as int);
                            } else {
                                let j = choose|j: int| 0 <= j < bi
                                    && budgets@[j].owner != actor
                                    && old_out[y].group_id == budgets@[j].group_id
                                    && old_out[y].owner == budgets@[j].owner;
                                assert(j != bi as int);
                            }
                        }
                        assert forall|x: int| 0 <= x < out@.len() implies
                            unique_sg_budget_ids(#[trigger] out@[x].subgroup_budgets@)
                        by {
                            if x < old_out.len() {
                                assert(out@[x] == old_out[x]);
                            } else {
                                assert(out@[x].subgroup_budgets@ =~= budgets@[bi as int].subgroup_budgets@);
                                assert(unique_sg_budget_ids(budgets@[bi as int].subgroup_budgets@));
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < out@.len() implies {
                        &&& (#[trigger] out@[k]).owner != actor
                        &&& exists|j: int| 0 <= j < bi + 1
                            && budgets@[j].owner != actor
                            && out@[k].group_id == budgets@[j].group_id
                            && out@[k].owner == budgets@[j].owner
                            && out@[k]@ == budgets@[j]@
                    } by {
                        if k < old_out.len() {
                            assert(out@[k] == old_out[k]);
                            let j = choose|j: int| 0 <= j < bi
                                && budgets@[j].owner != actor
                                && old_out[k].group_id == budgets@[j].group_id
                                && old_out[k].owner == budgets@[j].owner
                                && old_out[k]@ == budgets@[j]@;
                            assert(0 <= j < bi + 1);
                        } else {
                            assert(k == old_out.len());
                            assert(out@[k] == b_copy);
                            assert(budgets@[bi as int].owner != actor);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < bi + 1 && (#[trigger] budgets@[j]).owner != actor
                        implies exists|k: int| 0 <= k < out@.len()
                            && out@[k].group_id == budgets@[j].group_id
                            && out@[k].owner == budgets@[j].owner
                    by {
                        if j < bi {
                            let k = choose|k: int| 0 <= k < old_out.len()
                                && old_out[k].group_id == budgets@[j].group_id
                                && old_out[k].owner == budgets@[j].owner;
                            assert(out@[k] == old_out[k]);
                        } else {
                            let last_idx = old_out.len() as int;
                            assert(out@[last_idx].group_id == budgets@[bi as int].group_id);
                            assert(out@[last_idx].owner == budgets@[bi as int].owner);
                        }
                    }
                }
            }
            bi += 1;
        }
        proof {
            let m_old = budgets_to_map(budgets@);
            let m_new = budgets_to_map(out@);
            let m_spec = Map::new(
                m_old.dom().filter(|key: (GroupId, UserId)| key.1 != actor),
                |key: (GroupId, UserId)| m_old[key],
            );
            assert(m_new.dom() =~= m_spec.dom()) by {
                assert forall|key: (GroupId, UserId)|
                    m_new.contains_key(key) == m_spec.contains_key(key)
                by {
                    lemma_budgets_to_map_lookup(budgets@, key);
                    lemma_budgets_to_map_lookup(out@, key);
                    if m_new.contains_key(key) {
                        let k = choose|k: int| 0 <= k < out@.len()
                            && (out@[k].group_id, out@[k].owner) == key;
                        let j = choose|j: int| 0 <= j < budgets@.len()
                            && budgets@[j].owner != actor
                            && out@[k].group_id == budgets@[j].group_id
                            && out@[k].owner == budgets@[j].owner;
                        assert(key.1 != actor);
                        assert((budgets@[j].group_id, budgets@[j].owner) == key);
                    }
                    if m_spec.contains_key(key) {
                        let j = choose|j: int| 0 <= j < budgets@.len()
                            && (budgets@[j].group_id, budgets@[j].owner) == key;
                        assert(budgets@[j].owner != actor);
                        let k = choose|k: int| 0 <= k < out@.len()
                            && out@[k].group_id == budgets@[j].group_id
                            && out@[k].owner == budgets@[j].owner;
                        assert((out@[k].group_id, out@[k].owner) == key);
                    }
                }
            }
            assert forall|key: (GroupId, UserId)| m_new.contains_key(key) implies
                m_new[key] == m_spec[key]
            by {
                lemma_budgets_to_map_lookup(budgets@, key);
                lemma_budgets_to_map_lookup(out@, key);
                let k = choose|k: int| 0 <= k < out@.len()
                    && (out@[k].group_id, out@[k].owner) == key;
                let j = choose|j: int| 0 <= j < budgets@.len()
                    && budgets@[j].owner != actor
                    && out@[k].group_id == budgets@[j].group_id
                    && out@[k].owner == budgets@[j].owner
                    && out@[k]@ == budgets@[j]@;
                assert(m_old[key] == budgets@[j]@);
            }
        }
        out
    }

    fn erase_user_consents(
        consents: &Vec<ExecConsentRecord>,
        actor: UserId,
    ) -> (res: Vec<ExecConsentRecord>)
        requires
            unique_consent_owners(consents@),
        ensures
            unique_consent_owners(res@),
            consents_to_map(res@) =~= consents_to_map(consents@).remove(actor),
    {
        let mut out: Vec<ExecConsentRecord> = Vec::new();
        let ghost mut src_idx: Seq<int> = Seq::empty();
        let mut ci: usize = 0;
        while ci < consents.len()
            invariant
                0 <= ci <= consents.len(),
                unique_consent_owners(consents@),
                unique_consent_owners(out@),
                src_idx.len() == out@.len(),
                forall|k: int| 0 <= k < out@.len() ==> {
                    &&& 0 <= #[trigger] src_idx[k] < ci
                    &&& out@[k] == consents@[src_idx[k]]
                    &&& consents@[src_idx[k]].owner != actor
                },
                forall|j: int| 0 <= j < ci && (#[trigger] consents@[j]).owner != actor ==> {
                    exists|k: int| 0 <= k < out@.len() && out@[k] == consents@[j]
                },
            decreases consents.len() - ci,
        {
            if consents[ci].owner != actor {
                let c_copy = consents[ci];
                let ghost old_out = out@;
                let ghost old_src = src_idx;
                out.push(c_copy);
                proof {
                    src_idx = old_src.push(ci as int);
                    assert(unique_consent_owners(out@)) by {
                        assert forall|x: int, y: int|
                            0 <= x < out@.len() && 0 <= y < out@.len() && x != y
                            implies out@[x].owner != out@[y].owner
                        by {
                            if x < old_out.len() && y < old_out.len() {
                                assert(old_out[x].owner != old_out[y].owner);
                            } else if x < old_out.len() {
                                let j = old_src[x];
                                assert(0 <= j < ci && old_out[x] == consents@[j]);
                                assert(j != ci as int);
                            } else {
                                let j = old_src[y];
                                assert(0 <= j < ci && old_out[y] == consents@[j]);
                                assert(j != ci as int);
                            }
                        }
                    }
                    assert forall|k: int| 0 <= k < out@.len() implies {
                        &&& 0 <= #[trigger] src_idx[k] < ci + 1
                        &&& out@[k] == consents@[src_idx[k]]
                        &&& consents@[src_idx[k]].owner != actor
                    } by {
                        if k < old_out.len() {
                            assert(src_idx[k] == old_src[k]);
                            assert(out@[k] == old_out[k]);
                        } else {
                            assert(src_idx[k] == ci as int);
                            assert(out@[k] == c_copy);
                        }
                    }
                    assert forall|j: int|
                        0 <= j < ci + 1 && (#[trigger] consents@[j]).owner != actor
                        implies exists|k: int| 0 <= k < out@.len() && out@[k] == consents@[j]
                    by {
                        if j < ci {
                            let k = choose|k: int| 0 <= k < old_out.len() && old_out[k] == consents@[j];
                            assert(out@[k] == old_out[k]);
                        } else {
                            assert(out@[old_out.len() as int] == consents@[ci as int]);
                        }
                    }
                }
            }
            ci += 1;
        }
        proof {
            let m_old = consents_to_map(consents@);
            let m_new = consents_to_map(out@);
            let m_spec = m_old.remove(actor);
            assert(m_new.dom() =~= m_spec.dom()) by {
                assert forall|u: UserId| m_new.contains_key(u) == m_spec.contains_key(u) by {
                    lemma_consents_to_map_lookup(consents@, u);
                    lemma_consents_to_map_lookup(out@, u);
                    if m_new.contains_key(u) {
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k].owner == u;
                        let j = src_idx[k];
                        assert(0 <= j < consents@.len());
                        assert(consents@[j] == out@[k]);
                        assert(u != actor);
                    }
                    if m_spec.contains_key(u) {
                        let j = choose|j: int| 0 <= j < consents@.len() && consents@[j].owner == u;
                        assert(consents@[j].owner != actor);
                        let k = choose|k: int| 0 <= k < out@.len() && out@[k] == consents@[j];
                        assert(out@[k].owner == u);
                    }
                }
            }
            assert forall|u: UserId| m_new.contains_key(u) implies m_new[u] == m_spec[u] by {
                lemma_consents_to_map_lookup(consents@, u);
                lemma_consents_to_map_lookup(out@, u);
                let k = choose|k: int| 0 <= k < out@.len() && out@[k].owner == u;
                let j = src_idx[k];
                assert(0 <= j < consents@.len());
                assert(consents@[j] == out@[k]);
                assert(m_old[u] == consents@[j]@);
            }
        }
        out
    }

    /// Executable checked GDPR Art. 17 / CCPA Right to Erasure (`erase_user`).
    pub fn erase_user(&mut self, actor: UserId)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            final(self)@ == erase_user(old(self)@, actor),
    {
        let ghost old_state = old(self)@;
        let new_groups = Self::erase_user_groups(&self.groups, actor);
        let new_subgroups = Self::erase_user_subgroups(&self.subgroups, actor);
        let new_presents = Self::erase_user_presents(&self.presents, actor);
        let new_budgets = Self::erase_user_budgets(&self.budgets, actor);
        let new_consents = Self::erase_user_consents(&self.consents, actor);

        self.groups = new_groups;
        self.subgroups = new_subgroups;
        self.presents = new_presents;
        self.budgets = new_budgets;
        self.consents = new_consents;

        proof {
            let spec_erased = erase_user(old_state, actor);
            assert(self@.groups =~= spec_erased.groups);
            assert(self@.managed_persons == spec_erased.managed_persons);
            assert(self@.subgroups =~= spec_erased.subgroups);
            assert(self@.presents =~= spec_erased.presents);
            assert(self@.budgets =~= spec_erased.budgets);
            assert(self@.consents =~= spec_erased.consents);
            assert(self@ == spec_erased);
            lemma_account_erasure_preserves_wf_and_removes_pii(old_state, actor);
        }
    }
}

// ============================================================================
// 10. End-to-End Verified Scenarios (Privacy, Subgroups, Budgets & Compliance)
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
    let r_mp = state.create_managed_person(alice, family_group, child_timmy, true, true, false);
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
    let r_mp = state.create_managed_person(alice, family_group, child_timmy, true, true, false);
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

fn scenario_coppa_minor_minimization() {
    let alice: UserId = 1;
    let family_group: GroupId = 100;
    let child_timmy: ManagedPersonId = 200;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());

    let r_minor_no_guard =
        state.create_managed_person(alice, family_group, child_timmy, true, false, false);
    assert(r_minor_no_guard == Err(ProtocolError::MinorPolicyViolation));
    let r_minor_email =
        state.create_managed_person(alice, family_group, child_timmy, true, true, true);
    assert(r_minor_email == Err(ProtocolError::MinorPolicyViolation));
    let r_minor_ok =
        state.create_managed_person(alice, family_group, child_timmy, true, true, false);
    assert(r_minor_ok.is_ok());
    // Updating a minor to add an email or revoke guardian confirmation is rejected.
    let r_upd_bad = state.update_managed_person(alice, child_timmy, true, true, true);
    assert(r_upd_bad == Err(ProtocolError::MinorPolicyViolation));
    let r_upd_bad2 = state.update_managed_person(alice, child_timmy, true, false, false);
    assert(r_upd_bad2 == Err(ProtocolError::MinorPolicyViolation));
    // Updating to an adult profile with email is allowed.
    let r_upd_adult = state.update_managed_person(alice, child_timmy, false, false, true);
    assert(r_upd_adult.is_ok());
}

fn scenario_consent_gpc_privacy() {
    let alice: UserId = 1;
    let bob: UserId = 2;

    let mut state = ExecSystemState::new();
    // 1. Default GPC opt-out (`gpc_active && !explicit_override`) forces non-essential off.
    let r_c_gpc = state.record_consent(alice, 1, true, true, true, false);
    assert(r_c_gpc.is_ok());
    let alice_c = state.view_consent(alice, alice);
    assert(alice_c.is_some());
    assert(alice_c.unwrap().essential);
    assert(!alice_c.unwrap().preferences);
    assert(!alice_c.unwrap().external_media);
    assert(alice_c.unwrap().gpc_honored);
    // Consent is strictly private: Bob cannot read Alice's consent record.
    let bob_reads_alice_c = state.view_consent(alice, bob);
    assert(bob_reads_alice_c.is_none());
    // 2. Explicit override while GPC is active honors user choice and sets
    //    `gpc_honored = gpc_active && !req_prefs && !req_ext_media`.
    let r_c_override = state.record_consent(alice, 1, true, false, true, true);
    assert(r_c_override.is_ok());
    let alice_c2 = state.view_consent(alice, alice);
    assert(alice_c2.is_some());
    assert(alice_c2.unwrap().essential);
    assert(alice_c2.unwrap().preferences);
    assert(!alice_c2.unwrap().external_media);
    assert(!alice_c2.unwrap().gpc_honored);
    // 3. Explicit override opting out of all optional categories under GPC still marks `gpc_honored`.
    let r_c_override_off = state.record_consent(alice, 1, false, false, true, true);
    assert(r_c_override_off.is_ok());
    let alice_c3 = state.view_consent(alice, alice);
    assert(alice_c3.is_some());
    assert(alice_c3.unwrap().essential && !alice_c3.unwrap().preferences
        && !alice_c3.unwrap().external_media && alice_c3.unwrap().gpc_honored);
    // 4. Without GPC, requested preferences are honored while essential remains true.
    let r_c_bob = state.record_consent(bob, 1, true, false, false, false);
    assert(r_c_bob.is_ok());
    let bob_c = state.view_consent(bob, bob);
    assert(bob_c.is_some());
    assert(bob_c.unwrap().essential && bob_c.unwrap().preferences && !bob_c.unwrap().gpc_honored);
}

fn scenario_gdpr_export_blindness() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let family_group: GroupId = 100;
    let smith_sg: SubgroupId = 300;
    let alice_wish: PresentId = 2001;
    let family_wish: PresentId = 2002;
    let bob_wish: PresentId = 2004;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r3 = state.join_group(family_group, carol);
    assert(r3.is_ok());
    let r_sg = state.create_subgroup(alice, family_group, smith_sg);
    assert(r_sg.is_ok());
    let r_asgn = state.assign_member_to_subgroup(alice, family_group, smith_sg, alice);
    assert(r_asgn.is_ok());
    let r_p1 = state.add_present(
        alice,
        alice_wish,
        family_group,
        RecipientTarget::AccountUser(alice),
        11,
        Some(4_000),
    );
    assert(r_p1.is_ok());
    let r_p2 = state.add_present(
        alice,
        family_wish,
        family_group,
        RecipientTarget::Subgroup(smith_sg),
        12,
        Some(9_000),
    );
    assert(r_p2.is_ok());
    let r_p4 = state.add_present(
        bob,
        bob_wish,
        family_group,
        RecipientTarget::AccountUser(bob),
        14,
        Some(2_000),
    );
    assert(r_p4.is_ok());

    // Bob claims & purchases Alice's personal wish; Carol claims Alice's subgroup wish;
    // Alice claims Bob's wish.
    let r_cl1 = state.claim_present(bob, alice_wish);
    assert(r_cl1.is_ok());
    let r_pu1 = state.mark_purchased(bob, alice_wish, true);
    assert(r_pu1.is_ok());
    let r_cl2 = state.claim_present(carol, family_wish);
    assert(r_cl2.is_ok());
    let r_cl3 = state.claim_present(alice, bob_wish);
    assert(r_cl3.is_ok());

    let alice_export = state.export_user_data(alice);
    assert(alice_export@.my_wishes.contains_key(alice_wish));
    assert(alice_export@.my_wishes[alice_wish].claimed_by.is_none());
    assert(!alice_export@.my_wishes[alice_wish].purchased);
    assert(alice_export@.my_wishes.contains_key(family_wish));
    assert(alice_export@.my_wishes[family_wish].claimed_by.is_none());
    assert(!alice_export@.my_wishes[family_wish].purchased);
    assert(alice_export@.buying_commitments.contains_key(bob_wish));
    assert(alice_export@.buying_commitments[bob_wish].claimed_by == Some(alice));
}

fn scenario_gdpr_right_to_erasure() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let family_group: GroupId = 100;
    let alice_wish: PresentId = 2001;
    let bob_wish: PresentId = 2004;

    let mut state = ExecSystemState::new();
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r3 = state.join_group(family_group, carol);
    assert(r3.is_ok());
    let r_c = state.record_consent(bob, 1, true, false, false, false);
    assert(r_c.is_ok());
    let r_b = state.set_total_budget(bob, family_group, bob, Some(20_000));
    assert(r_b.is_ok());
    let r_p1 = state.add_present(
        alice,
        alice_wish,
        family_group,
        RecipientTarget::AccountUser(alice),
        11,
        Some(4_000),
    );
    assert(r_p1.is_ok());
    let r_p4 = state.add_present(
        bob,
        bob_wish,
        family_group,
        RecipientTarget::AccountUser(bob),
        14,
        Some(2_000),
    );
    assert(r_p4.is_ok());
    let r_cl = state.claim_present(bob, alice_wish);
    assert(r_cl.is_ok());
    let r_pu = state.mark_purchased(bob, alice_wish, true);
    assert(r_pu.is_ok());

    // Bob exercises GDPR Art. 17 / CCPA Right to Erasure.
    state.erase_user(bob);
    let bob_c_after = state.view_consent(bob, bob);
    assert(bob_c_after.is_none());
    let bob_b_after = state.view_budget(family_group, bob, bob);
    assert(bob_b_after.is_none());
    let bob_p_after = state.project_present(alice_wish, bob);
    assert(bob_p_after.is_none());
    assert(!state@.presents.contains_key(bob_wish));
    // Alice's gift (previously claimed & purchased by Bob) is released and Carol claims it.
    let carol_sees_released = state.project_present(alice_wish, carol);
    assert(carol_sees_released.is_some());
    assert(carol_sees_released.unwrap().claimed_by.is_none());
    assert(!carol_sees_released.unwrap().purchased);
    let r_carol_reclaim = state.claim_present(carol, alice_wish);
    assert(r_carol_reclaim.is_ok());
}

fn scenario_compliance_gdpr_coppa_gpc() {
    scenario_coppa_minor_minimization();
    scenario_consent_gpc_privacy();
    scenario_gdpr_export_blindness();
    scenario_gdpr_right_to_erasure();
}

fn main() {
    scenario_individual_privacy();
    scenario_managed_person_visibility();
    scenario_subgroup_privacy_and_conflict();
    scenario_private_budgets();
    scenario_compliance_gdpr_coppa_gpc();
}

} // verus!
