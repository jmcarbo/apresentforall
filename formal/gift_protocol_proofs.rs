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

/// Abstract specification model of the entire gift-matching system state.
pub ghost struct SystemState {
    pub groups: Map<GroupId, Group>,
    pub managed_persons: Map<ManagedPersonId, ManagedPerson>,
    pub subgroups: Map<SubgroupId, Subgroup>,
    pub presents: Map<PresentId, Present>,
    pub budgets: Map<(GroupId, UserId), BudgetPlan>,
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

/// All protocol actions for inductive trace verification.
pub ghost enum Action {
    CreateGroup { group_id: GroupId, creator: UserId },
    JoinGroup { group_id: GroupId, user: UserId },
    CreateManagedPerson { actor: UserId, group_id: GroupId, mp_id: ManagedPersonId },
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
            &&& s.groups[mp.group_id].members.contains(mp.created_by)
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

/// Global well-formedness invariant `wf(s)` of the generalized gift-matching protocol.
pub open spec fn wf(s: SystemState) -> bool {
    &&& wf_groups(s)
    &&& wf_managed_persons(s)
    &&& wf_subgroups(s)
    &&& wf_subgroup_partition(s)
    &&& wf_presents(s)
    &&& wf_budgets(s)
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
) -> Result<SystemState, ProtocolError> {
    if !s.groups.contains_key(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.managed_persons.contains_key(mp_id) {
        Err(ProtocolError::ManagedPersonAlreadyExists)
    } else {
        let mp = ManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
        };
        Ok(SystemState {
            managed_persons: s.managed_persons.insert(mp_id, mp),
            ..s
        })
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

pub open spec fn step(s: SystemState, action: Action) -> Result<SystemState, ProtocolError> {
    match action {
        Action::CreateGroup { group_id, creator } => create_group(s, group_id, creator),
        Action::JoinGroup { group_id, user } => join_group(s, group_id, user),
        Action::CreateManagedPerson { actor, group_id, mp_id } => {
            create_managed_person(s, actor, group_id, mp_id)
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
                &&& s_next.groups[q.group_id].members.contains(q.created_by)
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
                &&& s_next.groups[q.group_id].members.contains(q.created_by)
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
                &&& s_next.groups[p.group_id].members.contains(p.created_by)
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
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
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
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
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
)
    requires
        wf(s),
        create_managed_person(s, actor, group_id, mp_id).is_ok(),
    ensures
        wf(create_managed_person(s, actor, group_id, mp_id).unwrap()),
{
    let s_next = create_managed_person(s, actor, group_id, mp_id).unwrap();
    assert(wf_managed_persons(s_next)) by {
        assert forall|k: ManagedPersonId| #[trigger] s_next.managed_persons.contains_key(k) implies {
            let mp = s_next.managed_persons[k];
            &&& mp.id == k
            &&& s_next.groups.contains_key(mp.group_id)
            &&& s_next.groups[mp.group_id].members.contains(mp.created_by)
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
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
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
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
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
            &&& s_next.groups[p.group_id].members.contains(p.created_by)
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
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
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
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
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
            &&& s_next.groups[q.group_id].members.contains(q.created_by)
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

/// Single-step inductive preservation theorem over ALL 16 protocol actions.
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
        Action::CreateManagedPerson { actor, group_id, mp_id } => {
            lemma_create_managed_person_preserves_wf(s, actor, group_id, mp_id);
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
    }
}

/// Multi-step trace induction theorem:
/// Starting from `init_state()`, ANY arbitrary sequence of protocol actions across
/// groups, managed persons, subgroups, presents, claims, purchases, and budgets
/// yields a well-formed state satisfying all generalized privacy, exclusivity,
/// exclusive subgroup partitioning, price bound, and budget isolation invariants.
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
}

impl View for ExecManagedPerson {
    type V = ManagedPerson;

    open spec fn view(&self) -> ManagedPerson {
        ManagedPerson {
            id: self.id,
            group_id: self.group_id,
            created_by: self.created_by,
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

/// Concrete executable state machine for the generalized gift-matching protocol.
pub struct ExecSystemState {
    pub groups: Vec<ExecGroup>,
    pub managed_persons: Vec<ExecManagedPerson>,
    pub subgroups: Vec<ExecSubgroup>,
    pub presents: Vec<ExecPresent>,
    pub budgets: Vec<ExecBudgetRecord>,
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
        };
        proof {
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

    /// Executable checked `create_managed_person`.
    pub fn create_managed_person(
        &mut self,
        actor: UserId,
        group_id: GroupId,
        mp_id: ManagedPersonId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => {
                    Ok(final(self)@) == create_managed_person(old(self)@, actor, group_id, mp_id)
                }
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == create_managed_person(old(self)@, actor, group_id, mp_id)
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
        let mp = ExecManagedPerson {
            id: mp_id,
            group_id,
            created_by: actor,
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
            assert(self@ == create_managed_person(old(self)@, actor, group_id, mp_id).unwrap());
            lemma_create_managed_person_preserves_wf(old(self)@, actor, group_id, mp_id);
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
    let r_mp = state.create_managed_person(alice, family_group, child_timmy);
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
    let r_mp = state.create_managed_person(alice, family_group, child_timmy);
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

fn main() {
    scenario_individual_privacy();
    scenario_managed_person_visibility();
    scenario_subgroup_privacy_and_conflict();
    scenario_private_budgets();
}

} // verus!
