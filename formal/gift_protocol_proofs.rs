//! Formal Verification of the "A Present For All" Gift-Matching Protocol in Verus.
//!
//! This module formally models and verifies the core privacy, authorization,
//! exclusivity, and inductive safety invariants of the gift-matching domain:
//!
//! 1. **Recipient Blindness**: A recipient viewing their own present NEVER sees
//!    `claimed_by` or `purchased` status (`claimed_by == None && !purchased`).
//! 2. **Recipient Observational & Oracle Non-Interference**: Two well-formed
//!    states differing only in the claim/purchase status of a present `p`
//!    produce identical projected views for `p.recipient`, AND every
//!    recipient-invoked claim/unclaim/purchase action fails with the exact
//!    same error (`Err(SelfActionForbidden)`) regardless of claim status.
//! 3. **Group Visibility**: Any group member other than `p.recipient` sees the
//!    exact `claimed_by` and `purchased` status so duplicate purchases are
//!    prevented.
//! 4. **No Self-Claiming**: `claim_present` rejects `actor == p.recipient` with
//!    `Err(SelfActionForbidden)` before inspecting claim state, and `wf(s)`
//!    guarantees `p.claimed_by != Some(p.recipient)`.
//! 5. **Exclusivity (No Double-Buying)**: A present can only be claimed when
//!    unclaimed. Once claimed by `b1`, any claim attempt by another group member
//!    fails with `Err(AlreadyClaimed)` and leaves `claimed_by == Some(b1)`.
//! 6. **Authorization & Wishlist Ownership**: Only the current claimant can
//!    unclaim or toggle `purchased`; `purchased ==> claimed_by.is_some()`; only
//!    the recipient can add/edit/remove their own present; non-members have zero
//!    read or write access.
//! 7. **Inductive System Invariant Preservation**: `wf` holds for `init_state()`,
//!    is preserved by every single transition, and holds for every reachable
//!    state along any finite sequence of actions.
//! 8. **Verified Executable Refinement**: Concrete executable Rust state machine
//!    (`ExecSystemState`) whose `exec fn` transitions and projection function
//!    provably refine the abstract specification with zero `admit()` or `assume`.

use vstd::prelude::*;

verus! {

// ============================================================================
// 1. Domain Types
// ============================================================================

pub type UserId = u64;
pub type GroupId = u64;
pub type PresentId = u64;
pub type ContentId = u64;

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
}

/// Abstract specification model of a gift wishlist item.
pub ghost struct Present {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient: UserId,
    pub content_id: ContentId,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

/// Abstract specification model of a gift-exchange group.
pub ghost struct Group {
    pub id: GroupId,
    pub members: Set<UserId>,
}

/// Abstract specification model of the entire gift-matching system state.
pub ghost struct SystemState {
    pub groups: Map<GroupId, Group>,
    pub presents: Map<PresentId, Present>,
}

/// Viewer-projected view of a present (abstract specification model).
pub ghost struct PresentView {
    pub id: PresentId,
    pub recipient: UserId,
    pub content_id: ContentId,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

/// All protocol actions for inductive trace verification.
pub ghost enum Action {
    CreateGroup { group_id: GroupId, creator: UserId },
    JoinGroup { group_id: GroupId, user: UserId },
    AddPresent { actor: UserId, present_id: PresentId, group_id: GroupId, content_id: ContentId },
    EditPresent { actor: UserId, present_id: PresentId, new_content_id: ContentId },
    RemovePresent { actor: UserId, present_id: PresentId },
    ClaimPresent { actor: UserId, present_id: PresentId },
    UnclaimPresent { actor: UserId, present_id: PresentId },
    MarkPurchased { actor: UserId, present_id: PresentId, purchased: bool },
}

// ============================================================================
// 2. Global System Invariant
// ============================================================================

/// Global well-formedness invariant `wf(s)` of the gift-matching protocol.
pub open spec fn wf(s: SystemState) -> bool {
    // Every group's stored id matches its key in `groups`.
    &&& (forall|g_id: GroupId|
        #[trigger] s.groups.dom().contains(g_id) ==> s.groups[g_id].id == g_id)
    // Every present satisfies all structural, membership, anti-self-claim,
    // and purchase-implies-claim invariants.
    &&& (forall|p_id: PresentId|
        #[trigger] s.presents.dom().contains(p_id) ==> {
            let p = s.presents[p_id];
            &&& p.id == p_id
            &&& s.groups.dom().contains(p.group_id)
            &&& s.groups[p.group_id].members.contains(p.recipient)
            &&& match p.claimed_by {
                Some(buyer) => {
                    buyer != p.recipient && s.groups[p.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (p.purchased ==> p.claimed_by.is_some())
        })
}

/// Relation characterizing two states identical everywhere except possibly
/// the `claimed_by` and `purchased` fields of present `p_id`.
pub open spec fn states_differ_only_in_claim_status(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
) -> bool {
    &&& s1.groups == s2.groups
    &&& s1.presents.dom() == s2.presents.dom()
    &&& s1.presents.dom().contains(p_id)
    &&& (forall|q_id: PresentId|
        #[trigger] s1.presents.dom().contains(q_id) && q_id != p_id
            ==> s1.presents[q_id] == s2.presents[q_id])
    &&& s1.presents[p_id].id == s2.presents[p_id].id
    &&& s1.presents[p_id].group_id == s2.presents[p_id].group_id
    &&& s1.presents[p_id].recipient == s2.presents[p_id].recipient
    &&& s1.presents[p_id].content_id == s2.presents[p_id].content_id
}

// ============================================================================
// 3. Projection Function (Read Access & Privacy Filter)
// ============================================================================

/// Projects a present for `viewer`.
/// - Returns `None` if the present does not exist or `viewer` is not in the group.
/// - If `viewer == p.recipient`, redacts `claimed_by` to `None` and `purchased` to `false`.
/// - If `viewer != p.recipient` (another group member), exposes exact `claimed_by` and `purchased`.
pub open spec fn project_present(
    s: SystemState,
    p_id: PresentId,
    viewer: UserId,
) -> Option<PresentView> {
    if !s.presents.dom().contains(p_id) {
        None
    } else {
        let p = s.presents[p_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(viewer)
        {
            None
        } else if viewer == p.recipient {
            Some(PresentView {
                id: p.id,
                recipient: p.recipient,
                content_id: p.content_id,
                claimed_by: None,
                purchased: false,
            })
        } else {
            Some(PresentView {
                id: p.id,
                recipient: p.recipient,
                content_id: p.content_id,
                claimed_by: p.claimed_by,
                purchased: p.purchased,
            })
        }
    }
}

// ============================================================================
// 4. Specification State Transitions
// ============================================================================

pub open spec fn init_state() -> SystemState {
    SystemState {
        groups: Map::empty(),
        presents: Map::empty(),
    }
}

pub open spec fn create_group(
    s: SystemState,
    group_id: GroupId,
    creator: UserId,
) -> Result<SystemState, ProtocolError> {
    if s.groups.dom().contains(group_id) {
        Err(ProtocolError::GroupAlreadyExists)
    } else {
        let g = Group {
            id: group_id,
            members: Set::empty().insert(creator),
        };
        Ok(SystemState {
            groups: s.groups.insert(group_id, g),
            presents: s.presents,
        })
    }
}

pub open spec fn join_group(
    s: SystemState,
    group_id: GroupId,
    user: UserId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.dom().contains(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else {
        let old_g = s.groups[group_id];
        let new_g = Group {
            id: old_g.id,
            members: old_g.members.insert(user),
        };
        Ok(SystemState {
            groups: s.groups.insert(group_id, new_g),
            presents: s.presents,
        })
    }
}

pub open spec fn add_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    content_id: ContentId,
) -> Result<SystemState, ProtocolError> {
    if !s.groups.dom().contains(group_id) {
        Err(ProtocolError::GroupNotFound)
    } else if !s.groups[group_id].members.contains(actor) {
        Err(ProtocolError::NotGroupMember)
    } else if s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentAlreadyExists)
    } else {
        let p = Present {
            id: present_id,
            group_id,
            recipient: actor,
            content_id,
            claimed_by: None,
            purchased: false,
        };
        Ok(SystemState {
            groups: s.groups,
            presents: s.presents.insert(present_id, p),
        })
    }
}

pub open spec fn edit_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    new_content_id: ContentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if actor != p.recipient {
            Err(ProtocolError::NotRecipient)
        } else {
            let p_new = Present {
                content_id: new_content_id,
                ..p
            };
            Ok(SystemState {
                groups: s.groups,
                presents: s.presents.insert(present_id, p_new),
            })
        }
    }
}

pub open spec fn remove_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if actor != p.recipient {
            Err(ProtocolError::NotRecipient)
        } else {
            Ok(SystemState {
                groups: s.groups,
                presents: s.presents.remove(present_id),
            })
        }
    }
}

/// Note the check ordering: membership is checked first, then `actor == p.recipient`
/// (`SelfActionForbidden`) is checked BEFORE inspecting `p.claimed_by`.
/// This eliminates any timing/error oracle that could leak whether a recipient's
/// present has been claimed.
pub open spec fn claim_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if actor == p.recipient {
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
                groups: s.groups,
                presents: s.presents.insert(present_id, p_new),
            })
        }
    }
}

pub open spec fn unclaim_present(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
) -> Result<SystemState, ProtocolError> {
    if !s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if actor == p.recipient {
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
                groups: s.groups,
                presents: s.presents.insert(present_id, p_new),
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
    if !s.presents.dom().contains(present_id) {
        Err(ProtocolError::PresentNotFound)
    } else {
        let p = s.presents[present_id];
        if !s.groups.dom().contains(p.group_id)
            || !s.groups[p.group_id].members.contains(actor)
        {
            Err(ProtocolError::NotGroupMember)
        } else if actor == p.recipient {
            Err(ProtocolError::SelfActionForbidden)
        } else if p.claimed_by != Some(actor) {
            Err(ProtocolError::NotClaimedByActor)
        } else {
            let p_new = Present {
                purchased,
                ..p
            };
            Ok(SystemState {
                groups: s.groups,
                presents: s.presents.insert(present_id, p_new),
            })
        }
    }
}

pub open spec fn step(s: SystemState, action: Action) -> Result<SystemState, ProtocolError> {
    match action {
        Action::CreateGroup { group_id, creator } => create_group(s, group_id, creator),
        Action::JoinGroup { group_id, user } => join_group(s, group_id, user),
        Action::AddPresent { actor, present_id, group_id, content_id } => {
            add_present(s, actor, present_id, group_id, content_id)
        }
        Action::EditPresent { actor, present_id, new_content_id } => {
            edit_present(s, actor, present_id, new_content_id)
        }
        Action::RemovePresent { actor, present_id } => remove_present(s, actor, present_id),
        Action::ClaimPresent { actor, present_id } => claim_present(s, actor, present_id),
        Action::UnclaimPresent { actor, present_id } => unclaim_present(s, actor, present_id),
        Action::MarkPurchased { actor, present_id, purchased } => {
            mark_purchased(s, actor, present_id, purchased)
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
// 5. Formal Theorems & Proofs
// ============================================================================

/// Theorem 0: Initial state is well-formed.
pub proof fn lemma_init_state_wf()
    ensures
        wf(init_state()),
{
}

/// Theorem 1 (Recipient Blindness):
/// For any well-formed state `s`, any existing present `p_id`, and `viewer == p.recipient`,
/// `project_present(s, p_id, viewer)` ALWAYS returns `Some(view)` with
/// `view.claimed_by.is_none()` and `!view.purchased`.
pub proof fn lemma_recipient_blindness(s: SystemState, p_id: PresentId, viewer: UserId)
    requires
        wf(s),
        s.presents.dom().contains(p_id),
        viewer == s.presents[p_id].recipient,
    ensures
        project_present(s, p_id, viewer).is_some(),
        project_present(s, p_id, viewer).unwrap().id == p_id,
        project_present(s, p_id, viewer).unwrap().recipient == viewer,
        project_present(s, p_id, viewer).unwrap().claimed_by.is_none(),
        !project_present(s, p_id, viewer).unwrap().purchased,
{
    let p = s.presents[p_id];
    assert(s.groups.dom().contains(p.group_id));
    assert(s.groups[p.group_id].members.contains(p.recipient));
}

/// Theorem 2 (Recipient Observational & Oracle Non-Interference):
/// Given two well-formed states `s1` and `s2` identical except for `claimed_by` and
/// `purchased` on present `p_id`:
/// - The recipient's projected view of `p_id` (and of every present `q_id` in the
///   entire system) is identical in `s1` and `s2`.
/// - Every recipient-invoked buyer action (`claim_present`, `unclaim_present`,
///   `mark_purchased`) returns the exact same `Err(SelfActionForbidden)` in both
///   states, proving zero oracle / side-channel leakage.
/// - Recipient wishlist edits succeed in both states and preserve observational
///   equivalence; recipient removals succeed and yield identical post-states.
pub proof fn lemma_recipient_non_interference(
    s1: SystemState,
    s2: SystemState,
    p_id: PresentId,
    purchased_arg: bool,
    new_content: ContentId,
)
    requires
        wf(s1),
        wf(s2),
        states_differ_only_in_claim_status(s1, s2, p_id),
    ensures
        ({
            let recipient = s1.presents[p_id].recipient;
            // 1. Direct view of p_id is identical
            &&& project_present(s1, p_id, recipient) == project_present(s2, p_id, recipient)
            // 2. Whole-system view for recipient across ALL presents is identical
            &&& (forall|q_id: PresentId|
                project_present(s1, q_id, recipient) == project_present(s2, q_id, recipient))
            // 3. No error/oracle side channel on claim/unclaim/purchase
            &&& claim_present(s1, recipient, p_id) == Err(ProtocolError::SelfActionForbidden)
            &&& claim_present(s2, recipient, p_id) == Err(ProtocolError::SelfActionForbidden)
            &&& unclaim_present(s1, recipient, p_id) == Err(ProtocolError::SelfActionForbidden)
            &&& unclaim_present(s2, recipient, p_id) == Err(ProtocolError::SelfActionForbidden)
            &&& mark_purchased(s1, recipient, p_id, purchased_arg)
                == Err(ProtocolError::SelfActionForbidden)
            &&& mark_purchased(s2, recipient, p_id, purchased_arg)
                == Err(ProtocolError::SelfActionForbidden)
            // 4. Editing succeeds in both states and recipient views remain identical
            &&& edit_present(s1, recipient, p_id, new_content).is_ok()
            &&& edit_present(s2, recipient, p_id, new_content).is_ok()
            &&& project_present(
                edit_present(s1, recipient, p_id, new_content).unwrap(),
                p_id,
                recipient,
            ) == project_present(
                edit_present(s2, recipient, p_id, new_content).unwrap(),
                p_id,
                recipient,
            )
            // 5. Removing succeeds in both states and collapses them to identical states
            &&& remove_present(s1, recipient, p_id).is_ok()
            &&& remove_present(s2, recipient, p_id).is_ok()
            &&& remove_present(s1, recipient, p_id).unwrap()
                == remove_present(s2, recipient, p_id).unwrap()
        }),
{
    let recipient = s1.presents[p_id].recipient;
    let p1 = s1.presents[p_id];
    let p2 = s2.presents[p_id];
    assert(p1.group_id == p2.group_id);
    assert(s1.groups.dom().contains(p1.group_id));
    assert(s1.groups[p1.group_id].members.contains(recipient));
    assert(s2.groups.dom().contains(p2.group_id));
    assert(s2.groups[p2.group_id].members.contains(recipient));

    assert forall|q_id: PresentId|
        project_present(s1, q_id, recipient) == project_present(s2, q_id, recipient)
    by {
        if q_id != p_id && s1.presents.dom().contains(q_id) {
            assert(s1.presents[q_id] == s2.presents[q_id]);
        }
    }

    let r1 = remove_present(s1, recipient, p_id).unwrap();
    let r2 = remove_present(s2, recipient, p_id).unwrap();
    assert(r1.presents =~= r2.presents);
    assert(r1 == r2);
}

/// Theorem 3 (Group Visibility Prevents Duplicate Purchases):
/// For any well-formed state `s`, any present `p_id`, and any group member
/// `v != p.recipient`, `project_present(s, p_id, v)` exposes the exact
/// `p.claimed_by` and `p.purchased` values.
pub proof fn lemma_group_visibility_prevents_duplicates(
    s: SystemState,
    p_id: PresentId,
    v: UserId,
)
    requires
        wf(s),
        s.presents.dom().contains(p_id),
        s.groups[s.presents[p_id].group_id].members.contains(v),
        v != s.presents[p_id].recipient,
    ensures
        project_present(s, p_id, v) == Some(PresentView {
            id: s.presents[p_id].id,
            recipient: s.presents[p_id].recipient,
            content_id: s.presents[p_id].content_id,
            claimed_by: s.presents[p_id].claimed_by,
            purchased: s.presents[p_id].purchased,
        }),
{
    let p = s.presents[p_id];
    assert(s.groups.dom().contains(p.group_id));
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
)
    requires
        wf(s),
        s.presents.dom().contains(p_id),
        !s.groups[s.presents[p_id].group_id].members.contains(actor),
    ensures
        project_present(s, p_id, actor).is_none(),
        claim_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
        unclaim_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
        mark_purchased(s, actor, p_id, purchased) == Err(ProtocolError::NotGroupMember),
        edit_present(s, actor, p_id, new_content) == Err(ProtocolError::NotGroupMember),
        remove_present(s, actor, p_id) == Err(ProtocolError::NotGroupMember),
{
}

/// Theorem 5 (No Self-Claiming):
/// `claim_present(s, actor, p_id)` ALWAYS fails with `Err(SelfActionForbidden)`
/// when `actor == p.recipient` (regardless of whether `p` is claimed or unclaimed),
/// and `p.claimed_by != Some(p.recipient)` holds in every well-formed state.
pub proof fn lemma_no_self_claim(s: SystemState, actor: UserId, p_id: PresentId)
    requires
        wf(s),
        s.presents.dom().contains(p_id),
        actor == s.presents[p_id].recipient,
    ensures
        claim_present(s, actor, p_id) == Err(ProtocolError::SelfActionForbidden),
        s.presents[p_id].claimed_by != Some(actor),
{
    let p = s.presents[p_id];
    assert(s.groups.dom().contains(p.group_id));
    assert(s.groups[p.group_id].members.contains(actor));
}

/// Theorem 6 (Exclusivity / No Double-Buying):
/// If `p.claimed_by == Some(b1)`, then for ANY group member `actor != p.recipient`,
/// `claim_present(s, actor, p_id)` fails with `Err(AlreadyClaimed)`, and for ANY
/// actor whatsoever (member, non-member, or recipient), `claim_present` fails,
/// leaving `s` unchanged with `p.claimed_by == Some(b1)`.
pub proof fn lemma_exclusivity_no_double_buy(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    b1: UserId,
)
    requires
        wf(s),
        s.presents.dom().contains(p_id),
        s.presents[p_id].claimed_by == Some(b1),
    ensures
        claim_present(s, actor, p_id).is_err(),
        (s.groups[s.presents[p_id].group_id].members.contains(actor)
            && actor != s.presents[p_id].recipient)
            ==> claim_present(s, actor, p_id) == Err(ProtocolError::AlreadyClaimed),
        s.presents[p_id].claimed_by == Some(b1),
{
}

/// Theorem 7 (Claim Preconditions & Postconditions):
/// `claim_present` succeeds ONLY when the present exists, is unclaimed, `actor` is
/// a member of the group, and `actor != p.recipient`. Afterward `claimed_by == Some(actor)`,
/// `purchased == false`, all other presents are unchanged, and `wf(s_next)` holds.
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
            &&& s.presents.dom().contains(p_id)
            &&& s.presents[p_id].claimed_by.is_none()
            &&& actor != s.presents[p_id].recipient
            &&& s.groups[s.presents[p_id].group_id].members.contains(actor)
            &&& s_next.presents.dom() == s.presents.dom()
            &&& s_next.presents[p_id].claimed_by == Some(actor)
            &&& !s_next.presents[p_id].purchased
            &&& s_next.presents[p_id].recipient == s.presents[p_id].recipient
            &&& s_next.presents[p_id].group_id == s.presents[p_id].group_id
            &&& wf(s_next)
        }),
{
    let s_next = claim_present(s, actor, p_id).unwrap();
    assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
        let q = s_next.presents[q_id];
        &&& q.id == q_id
        &&& s_next.groups.dom().contains(q.group_id)
        &&& s_next.groups[q.group_id].members.contains(q.recipient)
        &&& match q.claimed_by {
            Some(buyer) => buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer),
            None => true,
        }
        &&& (q.purchased ==> q.claimed_by.is_some())
    } by {
        if q_id != p_id {
            assert(s.presents.dom().contains(q_id));
            assert(s_next.presents[q_id] == s.presents[q_id]);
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
            &&& s.presents.dom().contains(p_id)
            &&& s.presents[p_id].claimed_by == Some(actor)
            &&& actor != s.presents[p_id].recipient
            &&& s_next.presents[p_id].claimed_by.is_none()
            &&& !s_next.presents[p_id].purchased
            &&& wf(s_next)
        }),
        (s.presents.dom().contains(p_id) && s.presents[p_id].claimed_by != Some(actor))
            ==> unclaim_present(s, actor, p_id).is_err(),
{
    if unclaim_present(s, actor, p_id).is_ok() {
        let s_next = unclaim_present(s, actor, p_id).unwrap();
        assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.dom().contains(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.recipient)
            &&& match q.claimed_by {
                Some(buyer) => {
                    buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != p_id {
                assert(s.presents.dom().contains(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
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
            &&& s.presents.dom().contains(p_id)
            &&& s.presents[p_id].claimed_by == Some(actor)
            &&& actor != s.presents[p_id].recipient
            &&& s_next.presents[p_id].claimed_by == Some(actor)
            &&& s_next.presents[p_id].purchased == purchased
            &&& wf(s_next)
        }),
        (s.presents.dom().contains(p_id) && s.presents[p_id].claimed_by != Some(actor))
            ==> mark_purchased(s, actor, p_id, purchased).is_err(),
{
    if mark_purchased(s, actor, p_id, purchased).is_ok() {
        let s_next = mark_purchased(s, actor, p_id, purchased).unwrap();
        assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
            let q = s_next.presents[q_id];
            &&& q.id == q_id
            &&& s_next.groups.dom().contains(q.group_id)
            &&& s_next.groups[q.group_id].members.contains(q.recipient)
            &&& match q.claimed_by {
                Some(buyer) => {
                    buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer)
                }
                None => true,
            }
            &&& (q.purchased ==> q.claimed_by.is_some())
        } by {
            if q_id != p_id {
                assert(s.presents.dom().contains(q_id));
                assert(s_next.presents[q_id] == s.presents[q_id]);
            }
        }
    }
}

/// Theorem 10 (Recipient Owns Wishlist):
/// - `add_present` creates a present owned by `actor` (who must be a group member),
///   initially unclaimed and unpurchased, preserving `wf`.
/// - Only `p.recipient == actor` can `edit_present` or `remove_present`; both
///   preserve `wf`, and `edit_present` leaves `claimed_by`/`purchased` intact.
pub proof fn lemma_recipient_owns_wishlist(
    s: SystemState,
    actor: UserId,
    p_id: PresentId,
    g_id: GroupId,
    content_id: ContentId,
)
    requires
        wf(s),
    ensures
        add_present(s, actor, p_id, g_id, content_id).is_ok() ==> ({
            let s_next = add_present(s, actor, p_id, g_id, content_id).unwrap();
            &&& s.groups.dom().contains(g_id)
            &&& s.groups[g_id].members.contains(actor)
            &&& !s.presents.dom().contains(p_id)
            &&& s_next.presents[p_id].recipient == actor
            &&& s_next.presents[p_id].claimed_by.is_none()
            &&& !s_next.presents[p_id].purchased
            &&& wf(s_next)
        }),
        edit_present(s, actor, p_id, content_id).is_ok() ==> ({
            let s_next = edit_present(s, actor, p_id, content_id).unwrap();
            &&& s.presents.dom().contains(p_id)
            &&& s.presents[p_id].recipient == actor
            &&& s_next.presents[p_id].content_id == content_id
            &&& s_next.presents[p_id].claimed_by == s.presents[p_id].claimed_by
            &&& s_next.presents[p_id].purchased == s.presents[p_id].purchased
            &&& wf(s_next)
        }),
        (s.presents.dom().contains(p_id) && actor != s.presents[p_id].recipient)
            ==> edit_present(s, actor, p_id, content_id).is_err(),
        remove_present(s, actor, p_id).is_ok() ==> ({
            let s_next = remove_present(s, actor, p_id).unwrap();
            &&& s.presents.dom().contains(p_id)
            &&& s.presents[p_id].recipient == actor
            &&& !s_next.presents.dom().contains(p_id)
            &&& wf(s_next)
        }),
        (s.presents.dom().contains(p_id) && actor != s.presents[p_id].recipient)
            ==> remove_present(s, actor, p_id).is_err(),
{
    if add_present(s, actor, p_id, g_id, content_id).is_ok() {
        lemma_add_present_preserves_wf(s, actor, p_id, g_id, content_id);
    }
    if edit_present(s, actor, p_id, content_id).is_ok() {
        lemma_edit_present_preserves_wf(s, actor, p_id, content_id);
    }
    if remove_present(s, actor, p_id).is_ok() {
        lemma_remove_present_preserves_wf(s, actor, p_id);
    }
}

// ============================================================================
// 6. Inductive System Invariant Preservation Across Every Transition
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
    assert forall|g_id: GroupId| #[trigger] s_next.groups.dom().contains(g_id) implies
        s_next.groups[g_id].id == g_id
    by {
        if g_id != group_id {
            assert(s.groups.dom().contains(g_id));
            assert(s_next.groups[g_id] == s.groups[g_id]);
        }
    }
    assert forall|p_id: PresentId| #[trigger] s_next.presents.dom().contains(p_id) implies {
        let p = s_next.presents[p_id];
        &&& p.id == p_id
        &&& s_next.groups.dom().contains(p.group_id)
        &&& s_next.groups[p.group_id].members.contains(p.recipient)
        &&& match p.claimed_by {
            Some(buyer) => buyer != p.recipient && s_next.groups[p.group_id].members.contains(buyer),
            None => true,
        }
        &&& (p.purchased ==> p.claimed_by.is_some())
    } by {
        assert(s.presents.dom().contains(p_id));
        let p = s.presents[p_id];
        assert(s.groups.dom().contains(p.group_id));
        assert(p.group_id != group_id);
        assert(s_next.groups[p.group_id] == s.groups[p.group_id]);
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
    assert forall|g_id: GroupId| #[trigger] s_next.groups.dom().contains(g_id) implies
        s_next.groups[g_id].id == g_id
    by {
        assert(s.groups.dom().contains(g_id));
    }
    assert forall|p_id: PresentId| #[trigger] s_next.presents.dom().contains(p_id) implies {
        let p = s_next.presents[p_id];
        &&& p.id == p_id
        &&& s_next.groups.dom().contains(p.group_id)
        &&& s_next.groups[p.group_id].members.contains(p.recipient)
        &&& match p.claimed_by {
            Some(buyer) => buyer != p.recipient && s_next.groups[p.group_id].members.contains(buyer),
            None => true,
        }
        &&& (p.purchased ==> p.claimed_by.is_some())
    } by {
        assert(s.presents.dom().contains(p_id));
        let p = s.presents[p_id];
        assert(s.groups.dom().contains(p.group_id));
        if p.group_id == group_id {
            assert(s.groups[group_id].members.contains(p.recipient));
            assert(s_next.groups[group_id].members.contains(p.recipient));
            match p.claimed_by {
                Some(buyer) => {
                    assert(s.groups[group_id].members.contains(buyer));
                    assert(s_next.groups[group_id].members.contains(buyer));
                }
                None => {}
            }
        } else {
            assert(s_next.groups[p.group_id] == s.groups[p.group_id]);
        }
    }
}

pub proof fn lemma_add_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    group_id: GroupId,
    content_id: ContentId,
)
    requires
        wf(s),
        add_present(s, actor, present_id, group_id, content_id).is_ok(),
    ensures
        wf(add_present(s, actor, present_id, group_id, content_id).unwrap()),
{
    let s_next = add_present(s, actor, present_id, group_id, content_id).unwrap();
    assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
        let q = s_next.presents[q_id];
        &&& q.id == q_id
        &&& s_next.groups.dom().contains(q.group_id)
        &&& s_next.groups[q.group_id].members.contains(q.recipient)
        &&& match q.claimed_by {
            Some(buyer) => buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer),
            None => true,
        }
        &&& (q.purchased ==> q.claimed_by.is_some())
    } by {
        if q_id != present_id {
            assert(s.presents.dom().contains(q_id));
            assert(s_next.presents[q_id] == s.presents[q_id]);
        }
    }
}

pub proof fn lemma_edit_present_preserves_wf(
    s: SystemState,
    actor: UserId,
    present_id: PresentId,
    new_content_id: ContentId,
)
    requires
        wf(s),
        edit_present(s, actor, present_id, new_content_id).is_ok(),
    ensures
        wf(edit_present(s, actor, present_id, new_content_id).unwrap()),
{
    let s_next = edit_present(s, actor, present_id, new_content_id).unwrap();
    assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
        let q = s_next.presents[q_id];
        &&& q.id == q_id
        &&& s_next.groups.dom().contains(q.group_id)
        &&& s_next.groups[q.group_id].members.contains(q.recipient)
        &&& match q.claimed_by {
            Some(buyer) => buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer),
            None => true,
        }
        &&& (q.purchased ==> q.claimed_by.is_some())
    } by {
        if q_id != present_id {
            assert(s.presents.dom().contains(q_id));
            assert(s_next.presents[q_id] == s.presents[q_id]);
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
    assert forall|q_id: PresentId| #[trigger] s_next.presents.dom().contains(q_id) implies {
        let q = s_next.presents[q_id];
        &&& q.id == q_id
        &&& s_next.groups.dom().contains(q.group_id)
        &&& s_next.groups[q.group_id].members.contains(q.recipient)
        &&& match q.claimed_by {
            Some(buyer) => buyer != q.recipient && s_next.groups[q.group_id].members.contains(buyer),
            None => true,
        }
        &&& (q.purchased ==> q.claimed_by.is_some())
    } by {
        assert(s.presents.dom().contains(q_id));
        assert(q_id != present_id);
        assert(s_next.presents[q_id] == s.presents[q_id]);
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

/// Single-step inductive preservation theorem over ALL protocol actions.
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
        Action::AddPresent { actor, present_id, group_id, content_id } => {
            lemma_add_present_preserves_wf(s, actor, present_id, group_id, content_id);
        }
        Action::EditPresent { actor, present_id, new_content_id } => {
            lemma_edit_present_preserves_wf(s, actor, present_id, new_content_id);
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
    }
}

/// Multi-step trace induction theorem:
/// Starting from `init_state()`, ANY arbitrary sequence of protocol actions
/// yields a well-formed state satisfying recipient blindness, no self-claiming,
/// buyer membership, and `purchased ==> claimed_by.is_some()`.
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
// 7. Verified Executable Implementation (Refinement of Spec)
// ============================================================================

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
pub struct ExecPresent {
    pub id: PresentId,
    pub group_id: GroupId,
    pub recipient: UserId,
    pub content_id: ContentId,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

impl View for ExecPresent {
    type V = Present;

    open spec fn view(&self) -> Present {
        Present {
            id: self.id,
            group_id: self.group_id,
            recipient: self.recipient,
            content_id: self.content_id,
            claimed_by: self.claimed_by,
            purchased: self.purchased,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecPresentView {
    pub id: PresentId,
    pub recipient: UserId,
    pub content_id: ContentId,
    pub claimed_by: Option<UserId>,
    pub purchased: bool,
}

impl View for ExecPresentView {
    type V = PresentView;

    open spec fn view(&self) -> PresentView {
        PresentView {
            id: self.id,
            recipient: self.recipient,
            content_id: self.content_id,
            claimed_by: self.claimed_by,
            purchased: self.purchased,
        }
    }
}

pub open spec fn unique_group_ids(gs: Seq<ExecGroup>) -> bool {
    forall|i: int, j: int|
        0 <= i < gs.len() && 0 <= j < gs.len() && i != j ==> gs[i].id != gs[j].id
}

pub open spec fn unique_present_ids(ps: Seq<ExecPresent>) -> bool {
    forall|i: int, j: int|
        0 <= i < ps.len() && 0 <= j < ps.len() && i != j ==> ps[i].id != ps[j].id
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

pub open spec fn presents_to_map(ps: Seq<ExecPresent>) -> Map<PresentId, Present>
    decreases ps.len(),
{
    if ps.len() == 0 {
        Map::empty()
    } else {
        presents_to_map(ps.drop_last()).insert(ps.last().id, ps.last()@)
    }
}

// --- Refinement helper lemmas for Vec-backed maps ---

proof fn lemma_groups_to_map_lookup(gs: Seq<ExecGroup>, g_id: GroupId)
    requires
        unique_group_ids(gs),
    ensures
        groups_to_map(gs).dom().contains(g_id)
            <==> (exists|i: int| 0 <= i < gs.len() && gs[i].id == g_id),
        forall|i: int|
            0 <= i < gs.len() && gs[i].id == g_id
                ==> groups_to_map(gs).dom().contains(g_id)
                    && groups_to_map(gs)[g_id] == gs[i]@,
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
            if groups_to_map(gs).dom().contains(g_id) {
                assert(groups_to_map(prefix).dom().contains(g_id));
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
    decreases gs.len(),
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
        assert forall|k: GroupId| m1.dom().contains(k) == m2.dom().contains(k) by {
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
    assert forall|k: GroupId| m1.dom().contains(k) implies m1[k] == m2[k] by {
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

proof fn lemma_presents_to_map_lookup(ps: Seq<ExecPresent>, p_id: PresentId)
    requires
        unique_present_ids(ps),
    ensures
        presents_to_map(ps).dom().contains(p_id)
            <==> (exists|i: int| 0 <= i < ps.len() && ps[i].id == p_id),
        forall|i: int|
            0 <= i < ps.len() && ps[i].id == p_id
                ==> presents_to_map(ps).dom().contains(p_id)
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
            if presents_to_map(ps).dom().contains(p_id) {
                assert(presents_to_map(prefix).dom().contains(p_id));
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
        assert forall|k: PresentId| m1.dom().contains(k) == m2.dom().contains(k) by {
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
    assert forall|k: PresentId| m1.dom().contains(k) implies m1[k] == m2[k] by {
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
        assert forall|k: PresentId| m1.dom().contains(k) == m2.dom().contains(k) by {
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
    assert forall|k: PresentId| m1.dom().contains(k) implies m1[k] == m2[k] by {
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

/// Concrete executable state machine for the gift-matching protocol.
pub struct ExecSystemState {
    pub groups: Vec<ExecGroup>,
    pub presents: Vec<ExecPresent>,
}

impl View for ExecSystemState {
    type V = SystemState;

    open spec fn view(&self) -> SystemState {
        SystemState {
            groups: groups_to_map(self.groups@),
            presents: presents_to_map(self.presents@),
        }
    }
}

impl ExecSystemState {
    /// Concrete representation invariant + abstract protocol invariant `wf(self@)`.
    pub open spec fn exec_wf(&self) -> bool {
        &&& unique_group_ids(self.groups@)
        &&& unique_present_ids(self.presents@)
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
            presents: Vec::new(),
        };
        proof {
            lemma_init_state_wf();
        }
        res
    }

    fn find_group_idx(&self, group_id: GroupId) -> (res: Option<usize>)
        requires
            unique_group_ids(self.groups@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.groups@.len()
                    &&& self.groups@[idx as int].id == group_id
                    &&& self@.groups.dom().contains(group_id)
                    &&& self@.groups[group_id] == self.groups@[idx as int]@
                }
                None => !self@.groups.dom().contains(group_id),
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

    fn find_present_idx(&self, present_id: PresentId) -> (res: Option<usize>)
        requires
            unique_present_ids(self.presents@),
        ensures
            match res {
                Some(idx) => {
                    &&& (idx as int) < self.presents@.len()
                    &&& self.presents@[idx as int].id == present_id
                    &&& self@.presents.dom().contains(present_id)
                    &&& self@.presents[present_id] == self.presents@[idx as int]@
                }
                None => !self@.presents.dom().contains(present_id),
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

    fn group_has_member(group: &ExecGroup, user: UserId) -> (res: bool)
        ensures
            res == group@.members.contains(user),
    {
        let mut i: usize = 0;
        while i < group.members.len()
            invariant
                0 <= i <= group.members.len(),
                forall|j: int| 0 <= j < i ==> group.members@[j] != user,
            decreases group.members.len() - i,
        {
            if group.members[i] == user {
                assert(group.members@[i as int] == user);
                return true;
            }
            i += 1;
        }
        assert(!group.members@.to_set().contains(user)) by {
            if group.members@.to_set().contains(user) {
                let j = choose|j: int| 0 <= j < group.members@.len() && group.members@[j] == user;
                assert(group.members@[j] != user);
            }
        }
        false
    }

    /// Executable checked projection matching `project_present`.
    /// Statically guarantees recipient blindness and group visibility.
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
                    &&& (viewer == v.recipient ==> (v.claimed_by.is_none() && !v.purchased))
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
        if !Self::group_has_member(&self.groups[g_idx], viewer) {
            return None;
        }
        if viewer == p.recipient {
            Some(ExecPresentView {
                id: p.id,
                recipient: p.recipient,
                content_id: p.content_id,
                claimed_by: None,
                purchased: false,
            })
        } else {
            Some(ExecPresentView {
                id: p.id,
                recipient: p.recipient,
                content_id: p.content_id,
                claimed_by: p.claimed_by,
                purchased: p.purchased,
            })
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
        if Self::group_has_member(&self.groups[g_idx], user) {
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

    /// Executable checked `add_present`.
    pub fn add_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        group_id: GroupId,
        content_id: ContentId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == add_present(old(self)@, actor, present_id, group_id, content_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == add_present(old(self)@, actor, present_id, group_id, content_id)
                }
            },
    {
        let g_idx = match self.find_group_idx(group_id) {
            Some(idx) => idx,
            None => return Err(ProtocolError::GroupNotFound),
        };
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if self.find_present_idx(present_id).is_some() {
            return Err(ProtocolError::PresentAlreadyExists);
        }
        let new_present = ExecPresent {
            id: present_id,
            group_id,
            recipient: actor,
            content_id,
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
            assert(self@ == add_present(old(self)@, actor, present_id, group_id, content_id).unwrap());
            lemma_add_present_preserves_wf(old(self)@, actor, present_id, group_id, content_id);
        }
        Ok(())
    }

    /// Executable checked `edit_present`.
    pub fn edit_present(
        &mut self,
        actor: UserId,
        present_id: PresentId,
        new_content_id: ContentId,
    ) -> (res: Result<(), ProtocolError>)
        requires
            old(self).exec_wf(),
        ensures
            final(self).exec_wf(),
            match res {
                Ok(()) => Ok(final(self)@) == edit_present(old(self)@, actor, present_id, new_content_id),
                Err(e) => {
                    &&& final(self)@ == old(self)@
                    &&& Err(e) == edit_present(old(self)@, actor, present_id, new_content_id)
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
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor != p.recipient {
            return Err(ProtocolError::NotRecipient);
        }
        let ghost old_ps = self.presents@;
        p.content_id = new_content_id;
        self.presents.set(p_idx, p);
        proof {
            lemma_presents_to_map_update(old_ps, p_idx as int, p);
            assert(self@.presents =~= edit_present(old(self)@, actor, present_id, new_content_id).unwrap().presents);
            assert(self@ == edit_present(old(self)@, actor, present_id, new_content_id).unwrap());
            lemma_edit_present_preserves_wf(old(self)@, actor, present_id, new_content_id);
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
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor != p.recipient {
            return Err(ProtocolError::NotRecipient);
        }
        let ghost old_ps = self.presents@;
        let _removed = self.presents.remove(p_idx);
        proof {
            lemma_presents_to_map_remove(old_ps, p_idx as int);
            assert(self@.presents =~= remove_present(old(self)@, actor, present_id).unwrap().presents);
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
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor == p.recipient {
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
            assert(self@.presents =~= claim_present(old(self)@, actor, present_id).unwrap().presents);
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
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor == p.recipient {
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
            assert(self@.presents =~= unclaim_present(old(self)@, actor, present_id).unwrap().presents);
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
                Ok(()) => Ok(final(self)@) == mark_purchased(old(self)@, actor, present_id, purchased),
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
        if !Self::group_has_member(&self.groups[g_idx], actor) {
            return Err(ProtocolError::NotGroupMember);
        }
        if actor == p.recipient {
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
            assert(self@.presents =~= mark_purchased(old(self)@, actor, present_id, purchased).unwrap().presents);
            assert(self@ == mark_purchased(old(self)@, actor, present_id, purchased).unwrap());
            lemma_mark_purchased_preserves_wf(old(self)@, actor, present_id, purchased);
        }
        Ok(())
    }
}

// ============================================================================
// 8. End-to-End Verified Scenario
// ============================================================================

fn main() {
    let alice: UserId = 1;
    let bob: UserId = 2;
    let carol: UserId = 3;
    let outsider: UserId = 4;
    let family_group: GroupId = 100;
    let espresso_machine: PresentId = 1001;

    let mut state = ExecSystemState::new();

    // Alice creates a group and Bob & Carol join.
    let r1 = state.create_group(family_group, alice);
    assert(r1.is_ok());
    let r2 = state.join_group(family_group, bob);
    assert(r2.is_ok());
    let r3 = state.join_group(family_group, carol);
    assert(r3.is_ok());

    // Alice adds a wishlist item.
    let r4 = state.add_present(alice, espresso_machine, family_group, 42);
    assert(r4.is_ok());

    // Alice cannot self-claim her own present.
    let r_self = state.claim_present(alice, espresso_machine);
    assert(r_self == Err(ProtocolError::SelfActionForbidden));

    // Outsider cannot view or claim the present.
    let outsider_view = state.project_present(espresso_machine, outsider);
    assert(outsider_view.is_none());
    let r_outsider = state.claim_present(outsider, espresso_machine);
    assert(r_outsider == Err(ProtocolError::NotGroupMember));

    // Bob claims Alice's present.
    let r5 = state.claim_present(bob, espresso_machine);
    assert(r5.is_ok());

    // Carol tries to claim the same present -> blocked (no double-buying!).
    let r_double = state.claim_present(carol, espresso_machine);
    assert(r_double == Err(ProtocolError::AlreadyClaimed));

    // Bob marks it purchased; Carol cannot unclaim or toggle purchase.
    let r6 = state.mark_purchased(bob, espresso_machine, true);
    assert(r6.is_ok());
    let r_carol_unclaim = state.unclaim_present(carol, espresso_machine);
    assert(r_carol_unclaim == Err(ProtocolError::NotClaimedByActor));

    // Carol sees Bob's claim & purchased status (group visibility).
    let carol_view = state.project_present(espresso_machine, carol);
    assert(carol_view.is_some());
    assert(carol_view.unwrap().claimed_by == Some(bob));
    assert(carol_view.unwrap().purchased);

    // Alice (the recipient) stays 100% blind to Bob's claim & purchase!
    let alice_view = state.project_present(espresso_machine, alice);
    assert(alice_view.is_some());
    assert(alice_view.unwrap().claimed_by.is_none());
    assert(!alice_view.unwrap().purchased);

    // Even after Bob claimed & purchased, Alice still gets SelfActionForbidden
    // (same error as before claiming -> zero oracle leak).
    let r_self_after = state.claim_present(alice, espresso_machine);
    assert(r_self_after == Err(ProtocolError::SelfActionForbidden));
}

} // verus!
