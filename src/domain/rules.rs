use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::entities::{
    BudgetPlan, BudgetStatus, Group, MailEventKind, MailPreferences, ManagedPerson, PendingMember,
    Present, RecipientTarget, Subgroup, User, ValidatedPresentInput,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{ManagedPersonId, SubgroupId, UserId};
use crate::domain::views::{
    BudgetBucketView, BudgetSummaryView, BuyingPresentView, CoordinationOverviewView,
    CoordinationVisibility, GroupDeletePreviewView, GroupDetailView, GroupPresentView,
    GroupStatusTotalsView, GroupStatusView, ManagedPersonStatusView, ManagedPersonView,
    MemberStatusView, MemberSummaryView, MissingActionKind, MissingActionSeverity,
    MissingActionTargetKind, MissingActionTargetView, MissingActionView, PendingMemberStatusView,
    PendingMemberView, RecipientPresentView, SharedBuyerView, SharedPurchaseView, StatusActionTab,
    SubgroupStatusView, SubgroupView, UnassignedSpendView, UnassignedStatusView,
};

const MAX_NAME_LEN: usize = 200;
const MAX_DESCRIPTION_LEN: usize = 2000;
pub const MAX_URL_LEN: usize = 2048;
const MAX_GROUP_NAME_LEN: usize = 100;
const MAX_GROUP_DESCRIPTION_LEN: usize = 500;
const MAX_PERSON_NAME_LEN: usize = 100;
const MAX_SUBGROUP_NAME_LEN: usize = 100;
const MAX_EMAIL_LEN: usize = 254;
const MAX_EMAIL_LOCAL_LEN: usize = 64;
const MAX_EMAIL_LABEL_LEN: usize = 63;

/// Small-disk anti-flood and value bounds.
pub const MAX_PRESENTS_PER_GROUP: usize = 500;
pub const MAX_GROUPS_PER_USER: usize = 50;
pub const MAX_MEMBERS_PER_GROUP: usize = 100;
pub const MAX_PRICE_CENTS: u64 = 100_000_000;
pub const MAX_SUBGROUPS_PER_GROUP: usize = 50;
pub const MAX_MANAGED_PERSONS_PER_GROUP: usize = 100;
pub const MAX_PENDING_MEMBERS_PER_GROUP: usize = 50;
pub const MAX_NOTES_LEN: usize = 300;
pub const MAX_MAIL_NOTE_LEN: usize = 500;
pub const PENDING_INVITE_RESEND_COOLDOWN_SECONDS: i64 = 60;

/// Ensures a user does not exceed `MAX_GROUPS_PER_USER` memberships.
pub fn ensure_user_group_limit(current_group_count: usize) -> Result<(), DomainError> {
    if current_group_count >= MAX_GROUPS_PER_USER {
        return Err(DomainError::ValidationError(format!(
            "you may belong to at most {MAX_GROUPS_PER_USER} groups"
        )));
    }
    Ok(())
}

/// Ensures adding `candidate` to `group` does not exceed `MAX_MEMBERS_PER_GROUP`.
/// Idempotent if `candidate` is already a member of `group`.
pub fn ensure_group_member_limit(group: &Group, candidate: &UserId) -> Result<(), DomainError> {
    if !group.is_member(candidate) && group.member_ids.len() >= MAX_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "group has reached the maximum of {MAX_MEMBERS_PER_GROUP} members"
        )));
    }
    Ok(())
}

/// Ensures a group does not exceed `MAX_PRESENTS_PER_GROUP` presents.
pub fn ensure_group_present_limit(current_present_count: usize) -> Result<(), DomainError> {
    if current_present_count >= MAX_PRESENTS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "group has reached the maximum of {MAX_PRESENTS_PER_GROUP} presents"
        )));
    }
    Ok(())
}

/// Ensures a group does not exceed `MAX_SUBGROUPS_PER_GROUP` subgroups.
pub fn ensure_group_subgroup_limit(current_subgroup_count: usize) -> Result<(), DomainError> {
    if current_subgroup_count >= MAX_SUBGROUPS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "group has reached the maximum of {MAX_SUBGROUPS_PER_GROUP} subgroups"
        )));
    }
    Ok(())
}

/// Ensures a group does not exceed `MAX_MANAGED_PERSONS_PER_GROUP` managed persons.
pub fn ensure_group_managed_person_limit(current_count: usize) -> Result<(), DomainError> {
    if current_count >= MAX_MANAGED_PERSONS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "group has reached the maximum of {MAX_MANAGED_PERSONS_PER_GROUP} non-login people"
        )));
    }
    Ok(())
}

/// Ensures a group does not exceed `MAX_PENDING_MEMBERS_PER_GROUP` pending member invitations.
pub fn ensure_group_pending_member_limit(current_count: usize) -> Result<(), DomainError> {
    if current_count >= MAX_PENDING_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "group has reached the maximum of {MAX_PENDING_MEMBERS_PER_GROUP} pending member invitations"
        )));
    }
    Ok(())
}

/// CRITICAL GENERALIZED RECIPIENT PREDICATE.
///
/// Determines whether `actor` is a recipient of `present` within `group`:
/// - `AccountUser(uid)` -> `uid == actor`
/// - `ManagedPerson(_)` -> `false` (children / non-login people never log in)
/// - `Subgroup(sg_id)`  -> `actor` is assigned to `sg_id` in `group.member_subgroups`
pub fn is_present_recipient(present: &Present, actor: &UserId, group: &Group) -> bool {
    is_target_recipient(&present.effective_target(), actor, group)
}

pub fn is_target_recipient(target: &RecipientTarget, actor: &UserId, group: &Group) -> bool {
    match target {
        RecipientTarget::AccountUser(uid) => uid == actor,
        RecipientTarget::ManagedPerson(_) => false,
        RecipientTarget::Subgroup(sg_id) => group.member_subgroups.get(actor) == Some(sg_id),
    }
}

/// Determines whether `actor` is allowed to edit or delete `present` within `group`.
///
/// - `AccountUser(uid)` -> `uid == actor` OR any group admin (`group.is_admin(actor)`)
/// - `ManagedPerson(_)` -> any member of `group` (so parents/family can manage children's lists)
/// - `Subgroup(sg_id)`  -> members of `sg_id`, the member who created the shared wish, OR any group admin
pub fn can_manage_present(present: &Present, actor: &UserId, group: &Group) -> bool {
    if !group.is_member(actor) {
        return false;
    }
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => &uid == actor || group.is_admin(actor),
        RecipientTarget::ManagedPerson(_) => true,
        RecipientTarget::Subgroup(sg_id) => {
            group.user_subgroup_id(actor) == Some(&sg_id)
                || present.created_by.as_ref() == Some(actor)
                || group.is_admin(actor)
        }
    }
}

/// Determines whether `actor` originally authored `present`.
/// Treats legacy `AccountUser` records with `created_by == None` as authored by their
/// `recipient_id` so original owners retain authorship parity across migrations.
pub fn is_present_authored_by(present: &Present, actor: &UserId) -> bool {
    match present.created_by.as_ref() {
        Some(creator) => creator == actor,
        None => matches!(
            present.effective_target(),
            RecipientTarget::AccountUser(ref uid) if uid == actor
        ),
    }
}

/// Validates that `actor` is authorized to assign a newly created present to `target` within `group`.
///
/// SECURITY / CHECK-ORDERING INVARIANT:
/// Checks non-admin authorization (`Forbidden`) BEFORE checking target membership (`NotFound`)
/// so unauthorized members cannot probe whether arbitrary `UserId`s belong to the circle.
pub fn validate_present_target_for_add(
    target: &RecipientTarget,
    actor: &UserId,
    group: &Group,
) -> Result<(), DomainError> {
    if !group.is_member(actor) {
        return Err(DomainError::NotGroupMember);
    }
    match target {
        RecipientTarget::AccountUser(uid) => {
            if uid != actor {
                if !group.is_admin(actor) {
                    return Err(DomainError::Forbidden);
                }
                if !group.is_member(uid) {
                    return Err(DomainError::NotFound);
                }
            }
            Ok(())
        }
        RecipientTarget::ManagedPerson(mp_id) => {
            if group.find_managed_person(mp_id).is_none() {
                return Err(DomainError::NotFound);
            }
            Ok(())
        }
        RecipientTarget::Subgroup(sg_id) => {
            if group.find_subgroup(sg_id).is_none() {
                return Err(DomainError::NotFound);
            }
            Ok(())
        }
    }
}

/// Validates that `actor` is authorized to retarget an existing `present` to `new_target`
/// within `group` while preserving creator provenance (`created_by`) and guaranteeing
/// post-edit manageability (`can_manage_present(&after, actor, group) == true`).
///
/// SECURITY / CHECK-ORDERING INVARIANT:
/// Authorization (`Forbidden`) is always checked BEFORE target existence (`NotFound`),
/// and NONE of these checks inspect `claimed_by`, `claimed_at`, or `purchased`.
pub fn validate_present_target_for_edit(
    present: &Present,
    new_target: &RecipientTarget,
    actor: &UserId,
    group: &Group,
) -> Result<(), DomainError> {
    if !group.is_member(actor) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if !can_manage_present(present, actor, group) {
        return Err(DomainError::Forbidden);
    }

    if *new_target == present.effective_target() {
        return Ok(());
    }

    // Only a subgroup move has stricter rules than adding a new wish: a
    // non-author must still be able to manage it after the move.
    if let RecipientTarget::Subgroup(sg_id) = new_target
        && !group.is_admin(actor)
        && group.user_subgroup_id(actor) != Some(sg_id)
        && !is_present_authored_by(present, actor)
    {
        return Err(DomainError::Forbidden);
    }
    validate_present_target_for_add(new_target, actor, group)
}

/// Enforces Surprise Shield oracle resistance when assigning an `AccountUser` to a subgroup:
/// a member of `target_subgroup` MUST NEVER pull another signed-in user into their own subgroup,
/// because observing `409 Conflict` vs `200 OK` would reveal both that a shared gift is claimed
/// AND who claimed it.
pub fn ensure_assign_subgroup_oracle_safe(
    actor: &UserId,
    target_user: &UserId,
    target_subgroup: Option<&SubgroupId>,
    group: &Group,
) -> Result<(), DomainError> {
    if let Some(sg_id) = target_subgroup
        && actor != target_user
        && group.user_subgroup_id(actor) == Some(sg_id)
    {
        return Err(DomainError::SelfActionForbidden);
    }
    Ok(())
}

/// Prevents a member from being assigned to a subgroup while holding an active claim
/// on a gift targeting that subgroup, preserving the global anti-self-claim invariant:
/// `p.is_buyer(u) => !is_present_recipient(p, u, group)`.
pub fn can_assign_member_to_subgroup(
    user_id: &UserId,
    target_subgroup: Option<&SubgroupId>,
    presents: &[Present],
) -> Result<(), DomainError> {
    let Some(sg_id) = target_subgroup else {
        return Ok(());
    };

    let has_conflicting_claim = presents.iter().any(|p| {
        p.is_buyer(user_id)
            && matches!(p.effective_target(), RecipientTarget::Subgroup(ref target) if target == sg_id)
    });

    if has_conflicting_claim {
        return Err(DomainError::Conflict(
            "cannot assign member to a subgroup while they have an active claim on a present for that subgroup; unclaim the present first".to_owned(),
        ));
    }

    Ok(())
}

/// Resolves the unique subgroup bucket (if any) to which a present belongs in `group`.
/// Guarantees an exact partition: every present maps to either `Some(sg_id)` or `None` (unassigned).
pub fn present_subgroup_bucket(present: &Present, group: &Group) -> Option<SubgroupId> {
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => group.member_subgroups.get(&uid).cloned(),
        RecipientTarget::ManagedPerson(mp_id) => group
            .find_managed_person(&mp_id)
            .and_then(|mp| mp.subgroup_id.clone()),
        RecipientTarget::Subgroup(sg_id) => {
            if group.find_subgroup(&sg_id).is_some() {
                Some(sg_id)
            } else {
                None
            }
        }
    }
}

/// Classifies spending against an optional budget cap.
/// - `None` -> `Unbudgeted`
/// - `committed > limit` -> `Over`
/// - `committed >= 85% of limit` (with `limit > 0`) -> `Near`
/// - otherwise -> `Under`
pub fn budget_status(budget_cents: Option<u64>, committed_cents: u64) -> BudgetStatus {
    match budget_cents {
        None => BudgetStatus::Unbudgeted,
        Some(limit) => {
            if committed_cents > limit {
                BudgetStatus::Over
            } else if limit > 0
                && u128::from(committed_cents) * 100 >= u128::from(limit) * 85
            {
                BudgetStatus::Near
            } else {
                BudgetStatus::Under
            }
        }
    }
}

/// Pure computation of a buyer's private budget summary within `group`.
///
/// Partition invariants (mathematically guaranteed by `present_subgroup_bucket`):
/// - `sum(subgroups[i].committed_cents) + unassigned.committed_cents == total_committed_cents`
/// - `sum(subgroups[i].purchased_cents) + unassigned.purchased_cents == total_purchased_cents`
/// - `total_purchased_cents <= total_committed_cents`
pub fn compute_budget_summary(
    group: &Group,
    actor: &UserId,
    presents: &[Present],
    plan: Option<&BudgetPlan>,
) -> BudgetSummaryView {
    #[derive(Default)]
    struct BucketAcc {
        committed_cents: u64,
        purchased_cents: u64,
        item_count: usize,
        unpriced_item_count: usize,
    }

    let mut per_subgroup: BTreeMap<SubgroupId, BucketAcc> = BTreeMap::new();
    let mut unassigned = BucketAcc::default();

    for present in presents {
        if present.group_id != group.id {
            continue;
        }
        if is_present_recipient(present, actor, group) || !present.is_buyer(actor) {
            continue;
        }

        let bucket = match present_subgroup_bucket(present, group) {
            Some(sg_id) if group.find_subgroup(&sg_id).is_some() => {
                per_subgroup.entry(sg_id).or_default()
            }
            _ => &mut unassigned,
        };

        bucket.item_count += 1;
        match present.share_cents(actor) {
            Some(price) => {
                bucket.committed_cents = bucket.committed_cents.saturating_add(price);
                if present.purchased {
                    bucket.purchased_cents = bucket.purchased_cents.saturating_add(price);
                }
            }
            None => {
                bucket.unpriced_item_count += 1;
            }
        }
    }

    let mut sorted_subgroups: Vec<&Subgroup> = group.subgroups.iter().collect();
    sorted_subgroups.sort_by_key(|sg| sg.name.to_lowercase());

    let mut subgroup_views = Vec::with_capacity(sorted_subgroups.len());
    let mut total_committed_cents = unassigned.committed_cents;
    let mut total_purchased_cents = unassigned.purchased_cents;
    let mut total_item_count = unassigned.item_count;
    let mut total_unpriced_count = unassigned.unpriced_item_count;

    for sg in sorted_subgroups {
        let acc = per_subgroup.remove(&sg.id).unwrap_or_default();
        let budget_cents = plan.and_then(|p| p.subgroup_budgets.get(&sg.id).copied());
        let remaining_cents = budget_cents.map(|b| remaining_i64(b, acc.committed_cents));
        let status = budget_status(budget_cents, acc.committed_cents);

        total_committed_cents = total_committed_cents.saturating_add(acc.committed_cents);
        total_purchased_cents = total_purchased_cents.saturating_add(acc.purchased_cents);
        total_item_count += acc.item_count;
        total_unpriced_count += acc.unpriced_item_count;

        subgroup_views.push(BudgetBucketView {
            subgroup_id: sg.id.clone(),
            subgroup_name: sg.name.clone(),
            budget_cents,
            committed_cents: acc.committed_cents,
            purchased_cents: acc.purchased_cents,
            remaining_cents,
            item_count: acc.item_count,
            unpriced_item_count: acc.unpriced_item_count,
            status,
        });
    }

    let total_budget_cents = plan.and_then(|p| p.total_budget_cents);
    let total_remaining_cents =
        total_budget_cents.map(|b| remaining_i64(b, total_committed_cents));
    let total_status = budget_status(total_budget_cents, total_committed_cents);

    BudgetSummaryView {
        group_id: group.id.clone(),
        currency: group.currency.clone(),
        total_budget_cents,
        total_committed_cents,
        total_purchased_cents,
        total_remaining_cents,
        total_status,
        total_item_count,
        unpriced_item_count: total_unpriced_count,
        subgroups: subgroup_views,
        unassigned: UnassignedSpendView {
            committed_cents: unassigned.committed_cents,
            purchased_cents: unassigned.purchased_cents,
            item_count: unassigned.item_count,
            unpriced_item_count: unassigned.unpriced_item_count,
        },
        updated_at: plan.map(|p| p.updated_at),
    }
}

fn remaining_i64(budget_cents: u64, committed_cents: u64) -> i64 {
    let b = i128::from(budget_cents);
    let c = i128::from(committed_cents);
    (b - c).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Builds a `SubgroupView` from a `Subgroup` and its parent `Group`.
pub fn build_subgroup_view(subgroup: &Subgroup, group: &Group) -> SubgroupView {
    let mut member_user_ids: Vec<UserId> = group
        .member_subgroups
        .iter()
        .filter(|(_, sg_id)| *sg_id == &subgroup.id)
        .map(|(uid, _)| uid.clone())
        .collect();
    member_user_ids.sort();

    let mut managed_person_ids = group
        .managed_persons
        .iter()
        .filter(|mp| mp.subgroup_id.as_ref() == Some(&subgroup.id))
        .map(|mp| mp.id.clone())
        .collect::<Vec<_>>();
    managed_person_ids.sort();

    SubgroupView {
        id: subgroup.id.clone(),
        name: subgroup.name.clone(),
        description: subgroup.description.clone(),
        avatar_url: subgroup.effective_avatar_url(),
        has_custom_avatar: subgroup.has_custom_avatar(),
        member_user_ids,
        managed_person_ids,
        created_by: subgroup.created_by.clone(),
        created_at: subgroup.created_at,
    }
}

/// Resolves the effective avatar URL for any present's recipient target (group-scoped admin
/// override > user's custom uploaded avatar > Google OAuth picture for signed-in users;
/// custom uploaded avatar for managed persons and shared subgroup wishes).
pub fn resolve_target_avatar_url(
    present: &Present,
    group: &Group,
    users_map: &HashMap<UserId, User>,
) -> Option<String> {
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => group
            .member_group_avatar_id(&uid)
            .map(crate::domain::ids::AvatarId::public_url)
            .or_else(|| users_map.get(&uid).and_then(User::effective_avatar_url)),
        RecipientTarget::ManagedPerson(mp_id) => group
            .find_managed_person(&mp_id)
            .and_then(ManagedPerson::effective_avatar_url),
        RecipientTarget::Subgroup(sg_id) => group
            .find_subgroup(&sg_id)
            .and_then(Subgroup::effective_avatar_url),
    }
}

/// Builds a `ManagedPersonView` from a `ManagedPerson` and its parent `Group`.
pub fn build_managed_person_view(person: &ManagedPerson, group: &Group) -> ManagedPersonView {
    let subgroup_name = person
        .subgroup_id
        .as_ref()
        .and_then(|sg_id| group.find_subgroup(sg_id))
        .map(|sg| sg.name.clone());

    ManagedPersonView {
        id: person.id.clone(),
        name: person.name.clone(),
        email: person.email.clone(),
        notes: person.notes.clone(),
        subgroup_id: person.subgroup_id.clone(),
        subgroup_name,
        is_minor: person.is_minor,
        parental_consent_attested: person.parental_consent_attested,
        avatar_url: person.effective_avatar_url(),
        has_custom_avatar: person.has_custom_avatar(),
        created_by: person.created_by.clone(),
        created_at: person.created_at,
    }
}

/// Builds a `PendingMemberView` from a `PendingMember` and its parent `Group`.
pub fn build_pending_member_view(pending: &PendingMember, group: &Group) -> PendingMemberView {
    let subgroup_name = pending
        .subgroup_id
        .as_ref()
        .and_then(|sg_id| group.find_subgroup(sg_id))
        .map(|sg| sg.name.clone());

    PendingMemberView {
        id: pending.id.clone(),
        email: pending.email.clone(),
        name: pending.name.clone(),
        subgroup_id: pending.subgroup_id.clone(),
        subgroup_name,
        make_admin: pending.make_admin,
        avatar_url: pending.effective_avatar_url(),
        has_custom_avatar: pending.has_custom_avatar(),
        added_by: pending.added_by.clone(),
        created_at: pending.created_at,
        last_invited_at: pending.last_invited_at,
        invite_sent_count: pending.invite_sent_count,
    }
}

/// Builds a hydrated `GroupDetailView` from a `Group`, its resolved member `User` records,
/// the viewer's `UserId`, and the resolved `creator_name`.
pub fn build_group_detail_view(
    group: &Group,
    viewer: &UserId,
    member_users: &[User],
    creator_name: String,
) -> GroupDetailView {
    let mut members: Vec<MemberSummaryView> = member_users
        .iter()
        .map(|u| MemberSummaryView::from_user_in_group(u, group))
        .collect();
    members.sort_by_key(|m| m.name.to_lowercase());

    let mut subgroups: Vec<SubgroupView> = group
        .subgroups
        .iter()
        .map(|sg| build_subgroup_view(sg, group))
        .collect();
    subgroups.sort_by_key(|sg| sg.name.to_lowercase());

    let mut managed_persons: Vec<ManagedPersonView> = group
        .managed_persons
        .iter()
        .map(|mp| build_managed_person_view(mp, group))
        .collect();
    managed_persons.sort_by_key(|mp| mp.name.to_lowercase());

    let viewer_is_admin = group.is_admin(viewer);
    let mut pending_members: Vec<PendingMemberView> = group
        .pending_members
        .iter()
        .map(|pm| {
            let mut view = build_pending_member_view(pm, group);
            if !viewer_is_admin {
                view.last_invited_at = None;
                view.invite_sent_count = 0;
            }
            view
        })
        .collect();
    pending_members.sort_by_key(|pm| pm.name.to_lowercase());

    GroupDetailView {
        id: group.id.clone(),
        name: group.name.clone(),
        description: group.description.clone(),
        currency: group.currency.clone(),
        invite_code: group.invite_code.clone(),
        created_by: group.created_by.clone(),
        creator_name,
        is_creator: group.is_creator(viewer),
        is_admin: group.is_admin(viewer),
        reveal_own_claims: group.can_reveal_own_claims(viewer),
        member_count: group.member_ids.len(),
        members,
        pending_members,
        subgroups,
        managed_persons,
        created_at: group.created_at,
        pqc_key_id: None,
        pqc_key_fingerprint: None,
    }
}

/// Projects a present strictly blindly (for its recipient or authorized manager during add/edit),
/// stripping ALL claim and purchase state.
///
/// Guarantees non-interference: two `Present` values that differ only in
/// `claimed_by`, `claimed_at`, or `purchased` ALWAYS produce byte-for-byte identical
/// `RecipientPresentView` values.
pub fn project_for_recipient(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
) -> Result<RecipientPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if !is_present_recipient(present, viewer, group) && !can_manage_present(present, viewer, group)
    {
        return Err(DomainError::Forbidden);
    }

    let target = present.effective_target();

    Ok(RecipientPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        target_kind: target.kind_str().to_owned(),
        target_id: target.id_str().to_owned(),
        target_name,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        price_cents: present.price_cents,
        claimed_by_id: None,
        claimed_by_name: None,
        purchased: None,
        created_by_me: is_present_authored_by(present, viewer),
        created_at: present.created_at,
        updated_at: present.updated_at,
    })
}

/// Projects a present for its recipient's wishlist view (`GET /my-wishlist`).
///
/// SURPRISE SHIELD INVARIANT:
/// - For all non-admins and all hidden admins (`!group.can_reveal_own_claims(viewer)`):
///   `claimed_by_id`, `claimed_by_name`, and `purchased` are strictly `None` (identical to
///   `project_for_recipient`, guaranteeing non-interference and zero JSON key emission).
/// - ONLY when `group.can_reveal_own_claims(viewer)` is `true` (an admin who explicitly
///   unhid their own bought presents in this circle): populates `claimed_by_id`,
///   `claimed_by_name`, and `purchased`.
pub fn project_for_recipient_wishlist(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
    users_map: &HashMap<UserId, User>,
) -> Result<RecipientPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if !is_present_recipient(present, viewer, group) {
        return Err(DomainError::Forbidden);
    }

    let target = present.effective_target();
    let (claimed_by_id, claimed_by_name, purchased) = if group.can_reveal_own_claims(viewer) {
        let buyer_name = present.claimed_by.as_ref().map(|uid| {
            users_map
                .get(uid)
                .map(|u| u.name.clone())
                .unwrap_or_else(|| "Group Member".to_owned())
        });
        (present.claimed_by.clone(), buyer_name, Some(present.purchased))
    } else {
        (None, None, None)
    };

    Ok(RecipientPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        target_kind: target.kind_str().to_owned(),
        target_id: target.id_str().to_owned(),
        target_name,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        price_cents: present.price_cents,
        claimed_by_id,
        claimed_by_name,
        purchased,
        created_by_me: is_present_authored_by(present, viewer),
        created_at: present.created_at,
        updated_at: present.updated_at,
    })
}

/// Only used after checking that the viewer is an eligible non-recipient.
fn shared_purchase(
    present: &Present,
    viewer: &UserId,
    users: &HashMap<UserId, User>,
) -> Option<SharedPurchaseView> {
    present.co_buyers.as_ref()?;
    let buyers = present
        .buyers()
        .enumerate()
        .map(|(index, id)| SharedBuyerView {
            id: id.clone(),
            name: users
                .get(id)
                .map(|u| u.name.clone())
                .unwrap_or_else(|| "Unknown".to_owned()),
            share_cents: present.share_at(index),
        })
        .collect();
    Some(SharedPurchaseView {
        buyers,
        is_lead: present.claimed_by.as_ref() == Some(viewer),
        my_share_cents: present.share_cents(viewer),
    })
}

/// Projects a present for another member of the same group (strictly NOT a recipient).
pub fn project_for_group_member(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
    recipient_avatar_url: Option<String>,
    users: &HashMap<UserId, User>,
) -> Result<GroupPresentView, DomainError> {
    require_eligible_buyer(present, viewer, group)?;

    let target = present.effective_target();
    let subgroup_id = present_subgroup_bucket(present, group);
    let subgroup_name = subgroup_id
        .as_ref()
        .and_then(|sg_id| group.find_subgroup(sg_id))
        .map(|sg| sg.name.clone());

    Ok(GroupPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        recipient_name: target_name.clone(),
        recipient_avatar_url,
        target_kind: target.kind_str().to_owned(),
        target_id: target.id_str().to_owned(),
        target_name,
        subgroup_id,
        subgroup_name,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        price_cents: present.price_cents,
        claimed_by_id: present.claimed_by.clone(),
        claimed_by_name: present
            .claimed_by
            .as_ref()
            .and_then(|id| users.get(id))
            .map(|u| u.name.clone()),
        claimed_by_me: present.is_buyer(viewer),
        shared_purchase: shared_purchase(present, viewer, users),
        purchased: present.purchased,
        can_manage: can_manage_present(present, viewer, group),
        created_by_me: is_present_authored_by(present, viewer),
        created_at: present.created_at,
    })
}

/// Projects a buyer's shopping list. For personal exports (no member directory),
/// include only the buyer's own commitment and omit the other buyers entirely.
pub fn project_for_buyer(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
    recipient_avatar_url: Option<String>,
    users: Option<&HashMap<UserId, User>>,
) -> Result<BuyingPresentView, DomainError> {
    require_eligible_buyer(present, viewer, group)?;
    if !present.is_buyer(viewer) {
        return Err(DomainError::NotClaimer);
    }

    let target = present.effective_target();
    let subgroup_id = present_subgroup_bucket(present, group);
    let subgroup_name = subgroup_id
        .as_ref()
        .and_then(|sg_id| group.find_subgroup(sg_id))
        .map(|sg| sg.name.clone());
    let claimed_at = present.claimed_at.unwrap_or(present.updated_at);

    Ok(BuyingPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        recipient_name: target_name.clone(),
        recipient_avatar_url,
        target_kind: target.kind_str().to_owned(),
        target_id: target.id_str().to_owned(),
        target_name,
        subgroup_id,
        subgroup_name,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        price_cents: if users.is_some() {
            present.price_cents
        } else {
            present.share_cents(viewer)
        },
        shared_purchase: users.and_then(|directory| shared_purchase(present, viewer, directory)),
        purchased: present.purchased,
        claimed_at,
    })
}

/// Always check the recipient before consulting any purchase state. All
/// actions return the same error on a personal or family wish, even to admins.
fn require_eligible_buyer(
    present: &Present,
    actor: &UserId,
    group: &Group,
) -> Result<(), DomainError> {
    if !group.is_member(actor) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if is_present_recipient(present, actor, group) {
        return Err(DomainError::SelfActionForbidden);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub enum ClaimAction {
    Solo,
    StartShared,
    JoinShared,
}

pub fn apply_claim(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    apply_claim_action(present, actor, group, now, ClaimAction::Solo)
}

/// Starting a group purchase explicitly opens a reservation. Joining can never
/// create a new reservation or convert a solo buyer's existing commitment.
pub fn apply_claim_action(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    now: DateTime<Utc>,
    action: ClaimAction,
) -> Result<(), DomainError> {
    require_eligible_buyer(present, actor, group)?;
    match action {
        ClaimAction::Solo | ClaimAction::StartShared => {
            if present.claimed_by.is_some() {
                return Err(DomainError::AlreadyClaimed);
            }
            present.claimed_by = Some(actor.clone());
            present.co_buyers = matches!(action, ClaimAction::StartShared).then(Vec::new);
            present.claimed_at = Some(now);
            present.purchased = false;
        }
        ClaimAction::JoinShared => {
            if present.claimed_by.is_none() || present.purchased || present.is_buyer(actor) {
                return Err(DomainError::Conflict(
                    "Cannot join this group purchase".to_owned(),
                ));
            }
            let buyers = present.co_buyers.as_mut().ok_or_else(|| {
                DomainError::Conflict("This wish is reserved for a solo purchase".to_owned())
            })?;
            buyers.push(actor.clone());
        }
    }
    Ok(())
}

/// Each member releases only their own share. Freeze group membership once
/// bought so contributors cannot silently shift the cost to someone else.
pub fn apply_unclaim(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
) -> Result<(), DomainError> {
    require_eligible_buyer(present, actor, group)?;
    if !present.is_buyer(actor) {
        return Err(DomainError::NotClaimer);
    }
    if present.co_buyers.is_some() && present.purchased {
        return Err(DomainError::Conflict(
            "Undo the purchase before leaving the group buy".to_owned(),
        ));
    }
    present.remove_buyer(actor);
    Ok(())
}

/// One lead coordinates checkout even when several buyers share the price.
pub fn apply_mark_purchased(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    purchased: bool,
) -> Result<(), DomainError> {
    require_eligible_buyer(present, actor, group)?;
    if present.claimed_by.as_ref() != Some(actor) {
        return Err(DomainError::NotClaimer);
    }
    present.purchased = purchased;
    Ok(())
}

/// Pure domain transition: edit a present's wishlist details (authorized manager only) and
/// optionally reassign its recipient target (`new_target`).
///
/// SECURITY, SURPRISE SHIELD & ANTI-SELF-CLAIM INVARIANTS:
/// 1. Check ordering: membership (`NotGroupMember`) -> same group (`NotFound`) ->
///    `can_manage_present` (`Forbidden`) -> target authorization (`Forbidden`) ->
///    target existence (`NotFound`). Zero branches depend on `claimed_by`/`purchased`.
/// 2. When `new_target` is `None` or equals `present.effective_target()`: preserves existing
///    `recipient_target`, `recipient_id`, `created_by`, `claimed_by`, `claimed_at`, and
///    `purchased` untouched so buyers are not disrupted on normal edits.
/// 3. When `new_target` changes (`nt != present.effective_target()`):
///    - Backfills legacy `created_by` on `AccountUser` wishes with `created_by == None`
///      before overwriting `recipient_id` so creator provenance is preserved.
///    - Synchronizes `recipient_target = Some(nt)` and `recipient_id` (`uid` for
///      `AccountUser`, `actor` for `ManagedPerson`/`Subgroup`).
///    - **Unconditionally releases** `claimed_by = None`, `claimed_at = None`, `purchased = false`.
///      This simultaneously enforces:
///        * Anti-self-claim (`claimed_by == Some(u) => !is_present_recipient(p, u, group)`),
///        * Surprise Shield non-interference (moving a wish from a recipient target to a
///          non-recipient target can NEVER launder or expose who had claimed it), and
///        * Zero claim/buyer-discovery oracle (NEVER returns `409 Conflict` based on claim state).
pub fn apply_edit_present(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    input: ValidatedPresentInput,
    new_target: Option<RecipientTarget>,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    let old_target = present.effective_target();
    validate_present_target_for_edit(
        present,
        new_target.as_ref().unwrap_or(&old_target),
        actor,
        group,
    )?;

    if let Some(requested_target) = new_target
        && requested_target != old_target
    {
        if present.created_by.is_none()
            && let RecipientTarget::AccountUser(ref orig_uid) = old_target
        {
            present.created_by = Some(orig_uid.clone());
        }

        present.recipient_id = match &requested_target {
            RecipientTarget::AccountUser(uid) => uid.clone(),
            RecipientTarget::ManagedPerson(_) | RecipientTarget::Subgroup(_) => actor.clone(),
        };
        present.recipient_target = Some(requested_target);
        present.clear_claim();
    }

    present.name = input.name;
    present.description = input.description;
    present.url = input.url;
    present.image_url = input.image_url;
    present.price_cents = input.price_cents;
    present.updated_at = now;
    Ok(())
}

/// Validates an optional price or budget amount in integer minor units (cents).
pub fn validate_price_cents(price_cents: Option<u64>) -> Result<Option<u64>, DomainError> {
    if let Some(amount) = price_cents
        && amount > MAX_PRICE_CENTS
    {
        return Err(DomainError::ValidationError(format!(
            "amount must be at most {MAX_PRICE_CENTS} cents"
        )));
    }
    Ok(price_cents)
}

/// Validates and normalizes an optional ISO 4217 currency code (defaults to `"EUR"`).
/// Allowed values: `"EUR"`, `"USD"`, `"GBP"`.
pub fn validate_currency(currency: Option<&str>) -> Result<String, DomainError> {
    let Some(raw) = currency.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("EUR".to_owned());
    };
    let upper = raw.to_ascii_uppercase();
    match upper.as_str() {
        "EUR" | "USD" | "GBP" => Ok(upper),
        _ => Err(DomainError::ValidationError(
            "currency must be one of EUR, USD, or GBP".to_owned(),
        )),
    }
}

/// Validates and normalizes an optional email address (trimmed, lowercased, max 254 chars).
/// Empty or whitespace-only input normalizes to `None`.
pub fn validate_optional_email(email: Option<&str>) -> Result<Option<String>, DomainError> {
    let Some(raw) = email else {
        return Ok(None);
    };
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    if normalized.len() > MAX_EMAIL_LEN {
        return Err(DomainError::ValidationError(format!(
            "email must be at most {MAX_EMAIL_LEN} characters"
        )));
    }
    if normalized
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii())
    {
        return Err(DomainError::ValidationError(
            "email contains invalid characters".to_owned(),
        ));
    }

    let mut parts = normalized.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(DomainError::ValidationError(
            "email must be a valid email address".to_owned(),
        ));
    };

    if local.is_empty()
        || local.len() > MAX_EMAIL_LOCAL_LEN
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(is_valid_email_local_byte)
    {
        return Err(DomainError::ValidationError(
            "email local part is invalid".to_owned(),
        ));
    }

    if domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(DomainError::ValidationError(
            "email domain is invalid".to_owned(),
        ));
    }

    let labels: Vec<&str> = domain.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > MAX_EMAIL_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(DomainError::ValidationError(
                "email domain is invalid".to_owned(),
            ));
        }
    }

    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(DomainError::ValidationError(
            "email top-level domain is invalid".to_owned(),
        ));
    }

    Ok(Some(normalized))
}

/// Validates and normalizes a required email address (rejects empty/blank input).
pub fn validate_required_email(raw: &str) -> Result<String, DomainError> {
    validate_optional_email(Some(raw))?.ok_or_else(|| {
        DomainError::ValidationError("email must not be empty".to_owned())
    })
}

/// Derives a friendly display name from a normalized email address's local part when an
/// admin invites a member without specifying an explicit name.
pub fn derive_display_name_from_email(normalized_email: &str) -> String {
    let local = normalized_email.split('@').next().unwrap_or("");
    let words: Vec<String> = local
        .split(['.', '_', '-', '+'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect();

    let joined = words.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        "Invited Member".to_owned()
    } else if trimmed.chars().count() > MAX_PERSON_NAME_LEN {
        trimmed.chars().take(MAX_PERSON_NAME_LEN).collect()
    } else {
        trimmed.to_owned()
    }
}

fn is_valid_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
                | b'.'
        )
}

/// Validates a non-login person's name.
pub fn validate_person_name(name: &str) -> Result<String, DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(DomainError::ValidationError(
            "person name must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_PERSON_NAME_LEN {
        return Err(DomainError::ValidationError(format!(
            "person name must be at most {MAX_PERSON_NAME_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates a subgroup's name.
pub fn validate_subgroup_name(name: &str) -> Result<String, DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(DomainError::ValidationError(
            "subgroup name must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_SUBGROUP_NAME_LEN {
        return Err(DomainError::ValidationError(format!(
            "subgroup name must be at most {MAX_SUBGROUP_NAME_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates optional notes (trimmed, max `MAX_NOTES_LEN` characters).
pub fn validate_notes(notes: Option<&str>) -> Result<String, DomainError> {
    let trimmed = notes.map(str::trim).unwrap_or("");
    if trimmed.chars().count() > MAX_NOTES_LEN {
        return Err(DomainError::ValidationError(format!(
            "notes must be at most {MAX_NOTES_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes a present's user-provided fields.
pub fn validate_present_input(
    name: &str,
    description: &str,
    url: &str,
    image_url: Option<&str>,
    price_cents: Option<u64>,
) -> Result<ValidatedPresentInput, DomainError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(DomainError::ValidationError(
            "present name must not be empty".to_owned(),
        ));
    }
    if trimmed_name.chars().count() > MAX_NAME_LEN {
        return Err(DomainError::ValidationError(format!(
            "present name must be at most {MAX_NAME_LEN} characters"
        )));
    }

    let trimmed_description = description.trim();
    if trimmed_description.is_empty() {
        return Err(DomainError::ValidationError(
            "present description must not be empty".to_owned(),
        ));
    }
    if trimmed_description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(DomainError::ValidationError(format!(
            "present description must be at most {MAX_DESCRIPTION_LEN} characters"
        )));
    }

    let validated_url = validate_http_url(url, "url")?;

    let validated_image_url = match image_url {
        Some(raw) if !raw.trim().is_empty() => Some(validate_http_url(raw, "image_url")?.into()),
        _ => None,
    };

    let validated_price_cents = validate_price_cents(price_cents)?;

    Ok(ValidatedPresentInput {
        name: trimmed_name.to_owned(),
        description: trimmed_description.to_owned(),
        url: validated_url.into(),
        image_url: validated_image_url,
        price_cents: validated_price_cents,
    })
}

/// Validates a group name.
pub fn validate_group_name(name: &str) -> Result<String, DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(DomainError::ValidationError(
            "group name must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().count() > MAX_GROUP_NAME_LEN {
        return Err(DomainError::ValidationError(format!(
            "group name must be at most {MAX_GROUP_NAME_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an optional group description (trimmed, max 500 characters).
pub fn validate_group_description(description: Option<&str>) -> Result<String, DomainError> {
    let trimmed = description.map(str::trim).unwrap_or("");
    if trimmed.chars().count() > MAX_GROUP_DESCRIPTION_LEN {
        return Err(DomainError::ValidationError(format!(
            "group description must be at most {MAX_GROUP_DESCRIPTION_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Maximum raw share-sheet text accepted when extracting an embedded product URL.
pub const MAX_SHARE_TEXT_LEN: usize = 8_192;

/// Extracts the first `http://` or `https://` URL from pasted text (such as Amazon mobile
/// share-sheet text like `"Echa un vistazo... https://amzn.eu/d/abc1234."`) and trims
/// unbalanced trailing punctuation while preserving balanced parentheses/brackets.
///
/// Runs in strict $O(N)$ time on at most `MAX_SHARE_TEXT_LEN` bytes.
pub fn extract_http_url_from_share_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Cap scan window upfront so oversized payloads cannot consume CPU before validation.
    let bounded = if trimmed.len() > MAX_SHARE_TEXT_LEN {
        let mut end = MAX_SHARE_TEXT_LEN;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        &trimmed[..end]
    } else {
        trimmed
    };

    let lower = bounded.to_ascii_lowercase();
    let start = match (lower.find("https://"), lower.find("http://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let Some(idx) = start else {
        return bounded.to_owned();
    };

    let mut token = bounded[idx..]
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
        .next()
        .unwrap_or("");

    // Pre-count delimiter pairs in a single O(N) pass so trailing stripping is O(N) worst-case.
    let (mut open_paren, mut close_paren) = (0usize, 0usize);
    let (mut open_bracket, mut close_bracket) = (0usize, 0usize);
    let (mut open_brace, mut close_brace) = (0usize, 0usize);
    for ch in token.chars() {
        match ch {
            '(' => open_paren += 1,
            ')' => close_paren += 1,
            '[' => open_bracket += 1,
            ']' => close_bracket += 1,
            '{' => open_brace += 1,
            '}' => close_brace += 1,
            _ => {}
        }
    }

    while let Some(last) = token.chars().last() {
        let strip = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '…' | '»' | '”' | '’' => true,
            ')' if close_paren > open_paren => {
                close_paren -= 1;
                true
            }
            ']' if close_bracket > open_bracket => {
                close_bracket -= 1;
                true
            }
            '}' if close_brace > open_brace => {
                close_brace -= 1;
                true
            }
            _ => false,
        };
        if strip {
            let new_len = token.len() - last.len_utf8();
            token = &token[..new_len];
        } else {
            break;
        }
    }

    token.to_owned()
}

/// Validates that a URL uses strictly `http://` or `https://` with a non-empty host
/// and no embedded credentials (`user:pass@host`).
/// Rejects dangerous schemes such as `javascript:`, `data:`, `file:`, `vbscript:`.
pub fn validate_http_url(raw: &str, field_name: &str) -> Result<Url, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::ValidationError(format!(
            "{field_name} must not be empty"
        )));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(DomainError::ValidationError(format!(
            "{field_name} must be at most {MAX_URL_LEN} characters"
        )));
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        DomainError::ValidationError(format!("{field_name} must be a valid http or https URL"))
    })?;

    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(DomainError::ValidationError(format!(
                "{field_name} scheme '{scheme}' is not allowed; only http and https are permitted"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::ValidationError(format!(
            "{field_name} must not contain embedded credentials"
        )));
    }

    if parsed.host_str().is_none() {
        return Err(DomainError::ValidationError(format!(
            "{field_name} must include a valid host"
        )));
    }

    Ok(parsed)
}

/// Ensures `actor` is the circle organizer (`group.created_by == *actor`) and a member of `group`.
pub fn ensure_group_organizer(group: &Group, actor: &UserId) -> Result<(), DomainError> {
    if !group.is_member(actor) {
        return Err(DomainError::NotGroupMember);
    }
    if group.created_by != *actor {
        return Err(DomainError::Forbidden);
    }
    Ok(())
}

/// Ensures `actor` is a member AND an admin of `group` (either the creator or in `group.admin_ids`).
pub fn ensure_group_admin(group: &Group, actor: &UserId) -> Result<(), DomainError> {
    if !group.is_member(actor) {
        return Err(DomainError::NotGroupMember);
    }
    if !group.is_admin(actor) {
        return Err(DomainError::Forbidden);
    }
    Ok(())
}

/// Pure domain transition: promote or demote a group member's admin role.
///
/// INVARIANTS:
/// - Caller must be an admin of `group`.
/// - Target must be a member of `group`.
/// - The circle creator (`group.created_by`) can NEVER be demoted.
/// - Promoting an admin NEVER enables `admin_reveal_own_claims` (always defaults to hidden).
/// - Demoting an admin atomically removes them from BOTH `admin_ids` AND `admin_reveal_own_claims`.
pub fn apply_set_member_admin(
    group: &mut Group,
    actor: &UserId,
    target: &UserId,
    make_admin: bool,
) -> Result<(), DomainError> {
    ensure_group_admin(group, actor)?;
    if !group.is_member(target) {
        return Err(DomainError::NotFound);
    }
    if !make_admin && *target == group.created_by {
        return Err(DomainError::ValidationError(
            "The circle creator is always a group admin and cannot be demoted.".to_owned(),
        ));
    }
    if make_admin {
        if *target != group.created_by && !group.admin_ids.iter().any(|id| id == target) {
            group.admin_ids.push(target.clone());
        }
    } else {
        group.admin_ids.retain(|id| id != target);
        group.admin_reveal_own_claims.remove(target);
    }
    Ok(())
}

/// Pure domain transition: toggle an admin's own Surprise Shield override (`reveal_own_claims`).
///
/// Strictly per-admin: each admin may only reveal/hide claims on their OWN wishlist,
/// and non-admins always receive `Forbidden`.
pub fn apply_set_admin_reveal_own_claims(
    group: &mut Group,
    actor: &UserId,
    reveal: bool,
) -> Result<bool, DomainError> {
    ensure_group_admin(group, actor)?;
    if reveal {
        group.admin_reveal_own_claims.insert(actor.clone());
    } else {
        group.admin_reveal_own_claims.remove(actor);
    }
    Ok(group.can_reveal_own_claims(actor))
}

/// Ensures `actor` is authorized to preview or execute deletion of `group`.
///
/// Only the circle organizer (`group.created_by == *actor`) who is a member of `group`
/// may delete the circle (newly promoted co-admins cannot wipe the creator's circle).
pub fn ensure_can_delete_group(group: &Group, actor: &UserId) -> Result<(), DomainError> {
    ensure_group_organizer(group, actor)
}

/// Validates that the typed confirmation string matches the circle's exact name (after trimming).
pub fn validate_delete_group_confirmation(
    group: &Group,
    confirm_name: &str,
) -> Result<(), DomainError> {
    let trimmed = confirm_name.trim();
    if trimmed.is_empty() || trimmed != group.name.trim() {
        return Err(DomainError::ValidationError(
            "Type the exact circle name to confirm deletion.".to_owned(),
        ));
    }
    Ok(())
}

/// Computes a safe deletion impact preview for the circle organizer.
///
/// CRITICAL SURPRISE SHIELD (NON-INTERFERENCE):
/// Claims and purchases on ANY present where `is_present_recipient(present, actor, group)` is true
/// (both `actor`'s own personal wishes and shared wishes for `actor`'s own subgroup) are NEVER
/// counted in `my_active_claims_count` or `visible_other_claims_count`.
pub fn compute_delete_group_preview(
    group: &Group,
    actor: &UserId,
    presents: &[Present],
) -> Result<GroupDeletePreviewView, DomainError> {
    ensure_can_delete_group(group, actor)?;

    let mut present_count = 0usize;
    let mut my_active_claims_count = 0usize;
    let mut visible_other_claims_count = 0usize;

    for present in presents {
        if present.group_id != group.id {
            continue;
        }
        present_count += 1;

        if is_present_recipient(present, actor, group) {
            continue;
        }

        if present.claimed_by.is_some() {
            if present.is_buyer(actor) {
                my_active_claims_count += 1;
            } else {
                visible_other_claims_count += 1;
            }
        }
    }

    Ok(GroupDeletePreviewView {
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        member_count: group.member_ids.len(),
        managed_person_count: group.managed_persons.len(),
        subgroup_count: group.subgroups.len(),
        present_count,
        my_active_claims_count,
        visible_other_claims_count,
    })
}

/// Resolves the outbound email delivery address for an authenticated member.
///
/// SECURITY / SURPRISE SHIELD INVARIANT:
/// ALWAYS resolves strictly to the member's Google-OAuth-verified `user.email` (trimmed &
/// validated) — NEVER reads organizer-writable `group.member_contact_emails`, which is
/// strictly a circle contact directory field. This structurally guarantees that a circle
/// organizer can NEVER hijack another member's private shopping list, budgets, or buyer alerts.
pub fn resolve_member_email(user: &User) -> Option<String> {
    validate_optional_email(Some(&user.email)).ok().flatten()
}

/// Pure preference evaluation for automatic notification emails and organizer wishlist reminders.
pub fn should_deliver_auto_mail(prefs: &MailPreferences, kind: MailEventKind) -> bool {
    if !prefs.all_emails_enabled {
        return false;
    }
    match kind {
        MailEventKind::MemberJoined => prefs.notify_invites_and_membership,
        MailEventKind::WishAdded | MailEventKind::WishlistReminder => {
            prefs.notify_wishlist_updates
        }
        MailEventKind::ClaimedWishEdited
        | MailEventKind::ClaimedWishRemoved
        | MailEventKind::ClaimReleased => prefs.notify_gift_coordination,
        MailEventKind::GroupDeleted => prefs.notify_circle_lifecycle,
        MailEventKind::CircleInvite
        | MailEventKind::ShoppingListSummary
        | MailEventKind::TestEmail => true,
    }
}

/// SURPRISE SHIELD RECIPIENT SELECTION FOR PRESENT EVENTS.
///
/// Guarantees that a present's recipient (personal OR subgroup co-member) NEVER receives
/// any buyer/claim-correlated email:
/// - `ClaimedWishEdited` | `ClaimedWishRemoved`: all active buyers,
///   `!= actor_id`, member of `group`, and `!is_present_recipient(present, buyer_id, group)`.
/// - `ClaimReleased`: all group members `u != actor_id` where `!is_present_recipient(present, u, group)`.
/// - `WishAdded`: all group members `u != actor_id`.
pub fn select_mail_recipients_for_present_event(
    group: &Group,
    present: &Present,
    actor_id: &UserId,
    kind: MailEventKind,
) -> Vec<UserId> {
    if present.group_id != group.id {
        return Vec::new();
    }

    match kind {
        MailEventKind::ClaimedWishEdited | MailEventKind::ClaimedWishRemoved => present
            .buyers()
            .filter(|&id| {
                id != actor_id && group.is_member(id) && !is_present_recipient(present, id, group)
            })
            .cloned()
            .collect(),
        MailEventKind::ClaimReleased => {
            let mut out = Vec::new();
            for member_id in &group.member_ids {
                if member_id != actor_id
                    && !is_present_recipient(present, member_id, group)
                    && !out.contains(member_id)
                {
                    out.push(member_id.clone());
                }
            }
            out
        }
        MailEventKind::WishAdded => {
            let mut out = Vec::new();
            for member_id in &group.member_ids {
                if member_id != actor_id && !out.contains(member_id) {
                    out.push(member_id.clone());
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Selects notification recipients for group-level lifecycle events.
/// - `MemberJoined`: `[group.created_by]` if `group.created_by != actor_id` and still a member.
/// - `GroupDeleted`: all group members `u != actor_id`.
pub fn select_mail_recipients_for_group_event(
    group: &Group,
    actor_id: &UserId,
    kind: MailEventKind,
) -> Vec<UserId> {
    match kind {
        MailEventKind::MemberJoined => {
            if &group.created_by != actor_id && group.is_member(&group.created_by) {
                vec![group.created_by.clone()]
            } else {
                Vec::new()
            }
        }
        MailEventKind::GroupDeleted => {
            let mut out = Vec::new();
            for member_id in &group.member_ids {
                if member_id != actor_id && !out.contains(member_id) {
                    out.push(member_id.clone());
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Sanitizes untrusted text destined for an email header (such as `Subject`):
/// strips CR/LF, control characters, and Unicode Bidi override/isolate characters,
/// collapses whitespace runs, trims, and bounds to `max_len` chars.
pub fn sanitize_header_text(raw: &str, max_len: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_len));
    let mut prev_space = true;
    for ch in raw.chars() {
        if is_unicode_bidi_control(ch) {
            continue;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_len {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(max_len).collect::<String>().trim_end().to_owned()
    }
}

fn is_unicode_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validates an optional user-provided email note in a single bounded pass:
/// normalizes CRLF/CR to LF, strips non-newline control & Unicode Bidi override/isolate chars,
/// trims leading/trailing whitespace, and enforces `MAX_MAIL_NOTE_LEN` (500 characters).
pub fn validate_optional_note(raw: Option<&str>) -> Result<Option<String>, DomainError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    // Guard against allocation amplification on huge untrusted payloads.
    if text.len() > MAX_MAIL_NOTE_LEN * 16 {
        return Err(DomainError::ValidationError(format!(
            "note must be at most {MAX_MAIL_NOTE_LEN} characters"
        )));
    }

    let mut cleaned = String::with_capacity(text.len().min(MAX_MAIL_NOTE_LEN * 4));
    let mut chars = text.chars().peekable();
    let mut count = 0usize;
    let mut started = false;

    while let Some(ch) = chars.next() {
        let mapped = if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            '\n'
        } else {
            ch
        };
        if (mapped.is_control() && mapped != '\n') || is_unicode_bidi_control(mapped) {
            continue;
        }
        if !started {
            if mapped.is_whitespace() {
                continue;
            }
            started = true;
        }
        cleaned.push(mapped);
        count += 1;
        // Allow trailing whitespace past MAX_MAIL_NOTE_LEN only up to a small bound before trimming.
        if count > MAX_MAIL_NOTE_LEN + 128 && !mapped.is_whitespace() {
            return Err(DomainError::ValidationError(format!(
                "note must be at most {MAX_MAIL_NOTE_LEN} characters"
            )));
        }
    }

    let trimmed = cleaned.trim_end();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_MAIL_NOTE_LEN {
        return Err(DomainError::ValidationError(format!(
            "note must be at most {MAX_MAIL_NOTE_LEN} characters"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Enforces the per-recipient invitation resend cooldown (`PENDING_INVITE_RESEND_COOLDOWN_SECONDS`).
/// Clamps remaining milliseconds to `1..=max_ms` before ceiling division so sub-second
/// remainders never display 0 seconds and small backward clock adjustments remain bounded.
pub fn ensure_email_resend_cooldown(
    last_sent: DateTime<Utc>,
    recipient_label: &str,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    let elapsed = now.signed_duration_since(last_sent);
    let cooldown = chrono::Duration::seconds(PENDING_INVITE_RESEND_COOLDOWN_SECONDS);
    if elapsed < cooldown {
        let max_ms = PENDING_INVITE_RESEND_COOLDOWN_SECONDS * 1000;
        let remaining_ms = (cooldown - elapsed).num_milliseconds().clamp(1, max_ms) as u64;
        let remaining_secs = remaining_ms.div_ceil(1000) as i64;
        let safe_label = sanitize_header_text(recipient_label, MAX_PERSON_NAME_LEN);
        let label = if safe_label.is_empty() {
            "this person"
        } else {
            safe_label.as_str()
        };
        return Err(DomainError::RateLimited(format!(
            "An invitation was recently sent to {label}. Please wait {remaining_secs} second{} before resending.",
            if remaining_secs == 1 { "" } else { "s" }
        )));
    }
    Ok(())
}

/// Enforces the persisted per-pending-member invitation resend cooldown.
pub fn ensure_pending_invite_resend_cooldown(
    pending: &PendingMember,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if let Some(last_sent) = pending.last_invited_at {
        ensure_email_resend_cooldown(last_sent, &pending.name, now)?;
    }
    Ok(())
}

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent HTML/XSS injection
/// inside rendered email templates.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Formats an integer minor-unit price (`cents`) with a clean human-readable currency symbol.
pub fn format_price_cents_display(cents: u64, currency: &str) -> String {
    let upper = currency.trim().to_ascii_uppercase();
    if upper == "JPY" {
        return format!("¥{cents}");
    }
    let whole = cents / 100;
    let frac = cents % 100;
    match upper.as_str() {
        "EUR" => format!("€{whole}.{frac:02}"),
        "USD" => format!("${whole}.{frac:02}"),
        "GBP" => format!("£{whole}.{frac:02}"),
        other if !other.is_empty() => format!("{other} {whole}.{frac:02}"),
        _ => format!("{whole}.{frac:02}"),
    }
}

/// Minimum number of non-viewer-claimed, non-recipient wishes required before showing
/// circle-wide aggregate claim coverage (prevents singling out individual gifts in tiny circles
/// or via self-claim subtraction). Note: this is a UI-level overview safeguard rather than an
/// access-control boundary against `/others-wishlists`.
pub const MIN_COORDINATION_AGGREGATE_WISHES: usize = 3;

#[derive(Debug, Default, Clone, Copy)]
struct WishAccumulator {
    total: usize,
    priced: usize,
    unpriced: usize,
}

impl WishAccumulator {
    fn record(&mut self, price_cents: Option<u64>) {
        self.total += 1;
        if price_cents.is_some() {
            self.priced += 1;
        } else {
            self.unpriced += 1;
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct BucketWishStats {
    member_wish_count: usize,
    managed_person_wish_count: usize,
    shared_wish_count: usize,
    priced_wish_count: usize,
    unpriced_wish_count: usize,
    wishlist_total_value_cents: u128,
}

impl BucketWishStats {
    fn record(&mut self, target: &RecipientTarget, price_cents: Option<u64>) {
        match target {
            RecipientTarget::AccountUser(_) => self.member_wish_count += 1,
            RecipientTarget::ManagedPerson(_) => self.managed_person_wish_count += 1,
            RecipientTarget::Subgroup(_) => self.shared_wish_count += 1,
        }
        match price_cents {
            Some(price) => {
                self.priced_wish_count += 1;
                self.wishlist_total_value_cents = self
                    .wishlist_total_value_cents
                    .saturating_add(u128::from(price));
            }
            None => {
                self.unpriced_wish_count += 1;
            }
        }
    }

    fn total_wish_count(&self) -> usize {
        self.member_wish_count + self.managed_person_wish_count + self.shared_wish_count
    }

    fn clamped_total_value_cents(&self) -> u64 {
        self.wishlist_total_value_cents.min(u128::from(u64::MAX)) as u64
    }
}

fn exact_percent(part: usize, total: usize) -> Option<u8> {
    if total == 0 {
        None
    } else if part == 0 {
        Some(0)
    } else if part >= total {
        Some(100)
    } else {
        let p = u128::try_from(part).unwrap_or(0);
        let t = u128::try_from(total).unwrap_or(1);
        // Half-up rounding clamped to 1..=99 so non-zero progress never shows 0%
        // and incomplete progress never falsely shows 100%.
        let rounded = (p * 100 + t / 2) / t;
        Some(rounded.clamp(1, 99) as u8)
    }
}

fn exact_average_cents(total_cents: u128, priced_count: usize) -> Option<u64> {
    if priced_count == 0 {
        None
    } else {
        let count = u128::try_from(priced_count).unwrap_or(1);
        let avg = (total_cents.saturating_add(count / 2)) / count;
        Some(avg.min(u128::from(u64::MAX)) as u64)
    }
}

/// Computes the privacy-preserving, Surprise-Shielded status overview for `group`.
///
/// PRIVACY & ARITHMETIC INVARIANTS:
/// 1. Requires `group.is_member(viewer)` -> else `Err(DomainError::NotGroupMember)`.
/// 2. NEVER reads `present.purchased` (zero bought-gift disclosure).
/// 3. NEVER inspects `group.can_reveal_own_claims(viewer)` (unconditional Surprise Shield).
/// 4. NEVER takes or reads `BudgetPlan` (zero individual budget disclosure).
/// 5. Per-member, per-managed-person, per-subgroup, and unassigned sections depend ONLY on
///    structural membership and public wish metadata (zero claim/buyer/purchase fields).
/// 6. Circle-wide coordination coverage strictly excludes `is_present_recipient(p, viewer, group)`
///    and dangling deleted-subgroup presents (fail-closed), never exposes any buyer identity,
///    and suppresses aggregate counts when fewer than `MIN_COORDINATION_AGGREGATE_WISHES` (3)
///    non-viewer-claimed eligible wishes exist.
pub fn compute_group_status(
    group: &Group,
    viewer: &UserId,
    users_map: &HashMap<UserId, User>,
    presents: &[Present],
) -> Result<GroupStatusView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }

    // Precompute deduplicated lookup sets/maps once (eliminates O(N^2) scans and protects
    // partition invariants against stale/duplicate entity records).
    let mut active_member_ids: BTreeSet<&UserId> = BTreeSet::new();
    let mut active_member_emails: BTreeSet<String> = BTreeSet::new();
    for uid in &group.member_ids {
        if active_member_ids.insert(uid)
            && let Some(u) = users_map.get(uid)
        {
            let norm = u.email.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                active_member_emails.insert(norm);
            }
        }
    }

    let mut active_managed_ids: BTreeSet<&ManagedPersonId> = BTreeSet::new();
    let mut unique_managed_persons: Vec<&ManagedPerson> = Vec::new();
    for mp in &group.managed_persons {
        if active_managed_ids.insert(&mp.id) {
            unique_managed_persons.push(mp);
        }
    }

    let mut seen_subgroup_ids: BTreeSet<&SubgroupId> = BTreeSet::new();
    let mut unique_subgroups: Vec<&Subgroup> = Vec::new();
    let mut subgroup_names: HashMap<&SubgroupId, &str> = HashMap::new();
    for sg in &group.subgroups {
        if seen_subgroup_ids.insert(&sg.id) {
            subgroup_names.insert(&sg.id, sg.name.as_str());
            unique_subgroups.push(sg);
        }
    }

    let mut admin_ids: BTreeSet<&UserId> = group.admin_ids.iter().collect();
    admin_ids.insert(&group.created_by);

    let mut user_wishes: HashMap<UserId, WishAccumulator> = HashMap::new();
    let mut managed_wishes: HashMap<ManagedPersonId, WishAccumulator> = HashMap::new();
    let mut subgroup_wish_stats: HashMap<SubgroupId, BucketWishStats> = HashMap::new();
    let mut unassigned_wish_stats = BucketWishStats::default();

    let mut eligible_wish_count = 0usize;
    let mut shielded_own_wish_count = 0usize;
    let mut raw_eligible_claimed_count = 0usize;
    let mut viewer_claimed_eligible_count = 0usize;
    let mut others_unpriced_wish_count = 0usize;
    let mut min_price_cents: Option<u64> = None;
    let mut max_price_cents: Option<u64> = None;

    for present in presents {
        if present.group_id != group.id {
            continue;
        }

        let target = present.effective_target();
        let is_dangling_subgroup_present = match &target {
            RecipientTarget::AccountUser(uid) => {
                // Skip orphaned presents for removed/non-member accounts so partitions stay exact.
                if !active_member_ids.contains(uid) {
                    continue;
                }
                user_wishes
                    .entry(uid.clone())
                    .or_default()
                    .record(present.price_cents);
                false
            }
            RecipientTarget::ManagedPerson(mp_id) => {
                // Skip orphaned presents for deleted managed persons so partitions stay exact.
                if !active_managed_ids.contains(mp_id) {
                    continue;
                }
                managed_wishes
                    .entry(mp_id.clone())
                    .or_default()
                    .record(present.price_cents);
                false
            }
            RecipientTarget::Subgroup(sg_id) => !subgroup_names.contains_key(sg_id),
        };

        match present_subgroup_bucket(present, group) {
            Some(sg_id) if subgroup_names.contains_key(&sg_id) => {
                subgroup_wish_stats
                    .entry(sg_id)
                    .or_default()
                    .record(&target, present.price_cents);
            }
            _ => {
                unassigned_wish_stats.record(&target, present.price_cents);
            }
        }

        if let Some(price) = present.price_cents {
            min_price_cents = Some(min_price_cents.map_or(price, |cur| cur.min(price)));
            max_price_cents = Some(max_price_cents.map_or(price, |cur| cur.max(price)));
        }

        // CRITICAL SURPRISE SHIELD & ZERO BOUGHT-GIFT DISCLOSURE:
        // - Never read `present.purchased` anywhere in this function.
        // - Never read `present.claimed_by` when `is_present_recipient(present, viewer, group)`
        //   or for dangling deleted-subgroup presents (fail-closed privacy).
        // - Never expose any buyer identity; only check `is_some()` and self-claim count for Small-N.
        if is_present_recipient(present, viewer, group) || is_dangling_subgroup_present {
            shielded_own_wish_count += 1;
        } else {
            eligible_wish_count += 1;
            if present.price_cents.is_none() {
                others_unpriced_wish_count += 1;
            }
            if present.claimed_by.is_some() {
                raw_eligible_claimed_count += 1;
                if present.is_buyer(viewer) {
                    viewer_claimed_eligible_count += 1;
                }
            }
        }
    }

    let mut subgroup_members: HashMap<SubgroupId, Vec<MemberStatusView>> = HashMap::new();
    let mut unassigned_members: Vec<MemberStatusView> = Vec::new();
    let mut seen_members: BTreeSet<&UserId> = BTreeSet::new();

    for uid in &group.member_ids {
        if !seen_members.insert(uid) {
            continue;
        }
        let (name, avatar_url) = users_map
            .get(uid)
            .map(|u| (u.name.clone(), group.effective_member_avatar_url(u)))
            .unwrap_or_else(|| {
                (
                    "Group Member".to_owned(),
                    group
                        .member_group_avatar_id(uid)
                        .map(crate::domain::ids::AvatarId::public_url),
                )
            });
        let effective_sg = group
            .member_subgroups
            .get(uid)
            .filter(|sg_id| subgroup_names.contains_key(*sg_id))
            .cloned();
        let acc = user_wishes.get(uid).copied().unwrap_or_default();
        let row = MemberStatusView {
            id: uid.clone(),
            name,
            avatar_url,
            subgroup_id: effective_sg.clone(),
            is_admin: admin_ids.contains(uid),
            is_creator: uid == &group.created_by,
            is_viewer: uid == viewer,
            wish_count: acc.total,
            priced_wish_count: acc.priced,
            unpriced_wish_count: acc.unpriced,
            has_wishes: acc.total > 0,
        };
        if let Some(sg_id) = effective_sg {
            subgroup_members.entry(sg_id).or_default().push(row);
        } else {
            unassigned_members.push(row);
        }
    }

    let mut subgroup_managed: HashMap<SubgroupId, Vec<ManagedPersonStatusView>> = HashMap::new();
    let mut unassigned_managed: Vec<ManagedPersonStatusView> = Vec::new();
    for mp in unique_managed_persons {
        let effective_sg = mp
            .subgroup_id
            .as_ref()
            .filter(|sg_id| subgroup_names.contains_key(*sg_id))
            .cloned();
        let acc = managed_wishes.get(&mp.id).copied().unwrap_or_default();
        let row = ManagedPersonStatusView {
            id: mp.id.clone(),
            name: mp.name.clone(),
            avatar_url: mp.effective_avatar_url(),
            is_minor: mp.is_minor,
            subgroup_id: effective_sg.clone(),
            wish_count: acc.total,
            priced_wish_count: acc.priced,
            unpriced_wish_count: acc.unpriced,
            has_wishes: acc.total > 0,
        };
        if let Some(sg_id) = effective_sg {
            subgroup_managed.entry(sg_id).or_default().push(row);
        } else {
            unassigned_managed.push(row);
        }
    }

    let mut subgroup_pending: HashMap<SubgroupId, Vec<PendingMemberStatusView>> = HashMap::new();
    let mut unassigned_pending: Vec<PendingMemberStatusView> = Vec::new();
    let mut seen_pending_ids: BTreeSet<&crate::domain::ids::PendingMemberId> = BTreeSet::new();
    let mut seen_pending_emails: BTreeSet<String> = BTreeSet::new();
    for pm in &group.pending_members {
        if !seen_pending_ids.insert(&pm.id) {
            continue;
        }
        let norm_email = pm.email.trim().to_ascii_lowercase();
        if !norm_email.is_empty()
            && (active_member_emails.contains(&norm_email)
                || !seen_pending_emails.insert(norm_email))
        {
            continue;
        }
        let effective_sg = pm
            .subgroup_id
            .as_ref()
            .filter(|sg_id| subgroup_names.contains_key(*sg_id))
            .cloned();
        let row = PendingMemberStatusView {
            id: pm.id.clone(),
            name: pm.name.clone(),
            avatar_url: pm.effective_avatar_url(),
            subgroup_id: effective_sg.clone(),
            make_admin: pm.make_admin,
        };
        if let Some(sg_id) = effective_sg {
            subgroup_pending.entry(sg_id).or_default().push(row);
        } else {
            unassigned_pending.push(row);
        }
    }

    unique_subgroups.sort_by_cached_key(|sg| (sg.name.to_lowercase(), sg.id.as_str().to_owned()));

    let viewer_subgroup_id = group
        .user_subgroup_id(viewer)
        .filter(|sg_id| subgroup_names.contains_key(*sg_id))
        .cloned();
    let mut subgroup_views = Vec::with_capacity(unique_subgroups.len());

    let mut empty_subgroup_count = 0usize;
    let mut subgroups_without_wishes_count = 0usize;
    let mut assigned_active_people_count = 0usize;
    let mut total_member_count = 0usize;
    let mut total_managed_count = 0usize;
    let mut total_pending_count = 0usize;
    let mut total_people_with_wishes = 0usize;
    let mut total_member_wishes = 0usize;
    let mut total_managed_wishes = 0usize;
    let mut total_shared_wishes = 0usize;
    let mut total_priced_wishes = 0usize;
    let mut total_unpriced_wishes = 0usize;
    let mut total_wishlist_value_cents = 0u128;

    for sg in unique_subgroups {
        let mut members = subgroup_members.remove(&sg.id).unwrap_or_default();
        members.sort_by_cached_key(|m| (m.name.to_lowercase(), m.id.as_str().to_owned()));
        let mut managed_persons = subgroup_managed.remove(&sg.id).unwrap_or_default();
        managed_persons.sort_by_cached_key(|mp| (mp.name.to_lowercase(), mp.id.as_str().to_owned()));
        let mut pending_members = subgroup_pending.remove(&sg.id).unwrap_or_default();
        pending_members.sort_by_cached_key(|pm| (pm.name.to_lowercase(), pm.id.as_str().to_owned()));

        let stats = subgroup_wish_stats.remove(&sg.id).unwrap_or_default();
        let member_count = members.len();
        let managed_person_count = managed_persons.len();
        let active_people_count = member_count + managed_person_count;
        let pending_member_count = pending_members.len();
        let active_people_with_wishes_count = members.iter().filter(|m| m.has_wishes).count()
            + managed_persons.iter().filter(|mp| mp.has_wishes).count();
        let active_people_without_wishes_count =
            active_people_count.saturating_sub(active_people_with_wishes_count);
        let total_wish_count = stats.total_wish_count();
        let is_empty = active_people_count == 0 && pending_member_count == 0;
        let has_wishes = total_wish_count > 0;

        if is_empty {
            empty_subgroup_count += 1;
        } else if active_people_count > 0 && !has_wishes {
            subgroups_without_wishes_count += 1;
        }

        assigned_active_people_count += active_people_count;
        total_member_count += member_count;
        total_managed_count += managed_person_count;
        total_pending_count += pending_member_count;
        total_people_with_wishes += active_people_with_wishes_count;
        total_member_wishes += stats.member_wish_count;
        total_managed_wishes += stats.managed_person_wish_count;
        total_shared_wishes += stats.shared_wish_count;
        total_priced_wishes += stats.priced_wish_count;
        total_unpriced_wishes += stats.unpriced_wish_count;
        total_wishlist_value_cents =
            total_wishlist_value_cents.saturating_add(stats.wishlist_total_value_cents);

        subgroup_views.push(SubgroupStatusView {
            id: sg.id.clone(),
            name: sg.name.clone(),
            description: sg.description.clone(),
            avatar_url: sg.effective_avatar_url(),
            is_viewer_subgroup: viewer_subgroup_id.as_ref() == Some(&sg.id),
            member_count,
            managed_person_count,
            active_people_count,
            pending_member_count,
            active_people_with_wishes_count,
            active_people_without_wishes_count,
            wishlist_readiness_percent: exact_percent(
                active_people_with_wishes_count,
                active_people_count,
            ),
            member_wish_count: stats.member_wish_count,
            managed_person_wish_count: stats.managed_person_wish_count,
            shared_wish_count: stats.shared_wish_count,
            total_wish_count,
            priced_wish_count: stats.priced_wish_count,
            unpriced_wish_count: stats.unpriced_wish_count,
            price_coverage_percent: exact_percent(stats.priced_wish_count, total_wish_count),
            wishlist_total_value_cents: stats.clamped_total_value_cents(),
            wishlist_average_value_cents: exact_average_cents(
                stats.wishlist_total_value_cents,
                stats.priced_wish_count,
            ),
            is_empty,
            has_wishes,
            members,
            managed_persons,
            pending_members,
        });
    }

    unassigned_members.sort_by_cached_key(|m| (m.name.to_lowercase(), m.id.as_str().to_owned()));
    unassigned_managed.sort_by_cached_key(|mp| (mp.name.to_lowercase(), mp.id.as_str().to_owned()));
    unassigned_pending.sort_by_cached_key(|pm| (pm.name.to_lowercase(), pm.id.as_str().to_owned()));

    let unassigned_member_count = unassigned_members.len();
    let unassigned_managed_count = unassigned_managed.len();
    let unassigned_active_people_count = unassigned_member_count + unassigned_managed_count;
    let unassigned_pending_count = unassigned_pending.len();
    let unassigned_with_wishes = unassigned_members.iter().filter(|m| m.has_wishes).count()
        + unassigned_managed.iter().filter(|mp| mp.has_wishes).count();
    let unassigned_without_wishes =
        unassigned_active_people_count.saturating_sub(unassigned_with_wishes);
    let unassigned_total_wishes = unassigned_wish_stats.total_wish_count();

    total_member_count += unassigned_member_count;
    total_managed_count += unassigned_managed_count;
    total_pending_count += unassigned_pending_count;
    total_people_with_wishes += unassigned_with_wishes;
    total_member_wishes += unassigned_wish_stats.member_wish_count;
    total_managed_wishes += unassigned_wish_stats.managed_person_wish_count;
    total_shared_wishes += unassigned_wish_stats.shared_wish_count;
    total_priced_wishes += unassigned_wish_stats.priced_wish_count;
    total_unpriced_wishes += unassigned_wish_stats.unpriced_wish_count;
    total_wishlist_value_cents = total_wishlist_value_cents
        .saturating_add(unassigned_wish_stats.wishlist_total_value_cents);

    let unassigned_view = UnassignedStatusView {
        member_count: unassigned_member_count,
        managed_person_count: unassigned_managed_count,
        active_people_count: unassigned_active_people_count,
        pending_member_count: unassigned_pending_count,
        active_people_with_wishes_count: unassigned_with_wishes,
        active_people_without_wishes_count: unassigned_without_wishes,
        wishlist_readiness_percent: exact_percent(
            unassigned_with_wishes,
            unassigned_active_people_count,
        ),
        member_wish_count: unassigned_wish_stats.member_wish_count,
        managed_person_wish_count: unassigned_wish_stats.managed_person_wish_count,
        shared_wish_count: unassigned_wish_stats.shared_wish_count,
        total_wish_count: unassigned_total_wishes,
        priced_wish_count: unassigned_wish_stats.priced_wish_count,
        unpriced_wish_count: unassigned_wish_stats.unpriced_wish_count,
        price_coverage_percent: exact_percent(
            unassigned_wish_stats.priced_wish_count,
            unassigned_total_wishes,
        ),
        wishlist_total_value_cents: unassigned_wish_stats.clamped_total_value_cents(),
        wishlist_average_value_cents: exact_average_cents(
            unassigned_wish_stats.wishlist_total_value_cents,
            unassigned_wish_stats.priced_wish_count,
        ),
        members: unassigned_members,
        managed_persons: unassigned_managed,
        pending_members: unassigned_pending,
    };

    let active_people_count = total_member_count + total_managed_count;
    let active_people_without_wishes_count =
        active_people_count.saturating_sub(total_people_with_wishes);
    let total_wish_count = total_member_wishes + total_managed_wishes + total_shared_wishes;
    let subgroup_count = subgroup_views.len();

    let totals = GroupStatusTotalsView {
        member_count: total_member_count,
        managed_person_count: total_managed_count,
        active_people_count,
        pending_member_count: total_pending_count,
        subgroup_count,
        empty_subgroup_count,
        subgroups_without_wishes_count,
        assigned_active_people_count,
        unassigned_active_people_count,
        active_people_with_wishes_count: total_people_with_wishes,
        active_people_without_wishes_count,
        wishlist_readiness_percent: exact_percent(total_people_with_wishes, active_people_count),
        invite_acceptance_percent: exact_percent(
            total_member_count,
            total_member_count.saturating_add(total_pending_count),
        ),
        subgroup_assignment_percent: if subgroup_count == 0 {
            None
        } else {
            exact_percent(assigned_active_people_count, active_people_count)
        },
        member_wish_count: total_member_wishes,
        managed_person_wish_count: total_managed_wishes,
        shared_wish_count: total_shared_wishes,
        total_wish_count,
        priced_wish_count: total_priced_wishes,
        unpriced_wish_count: total_unpriced_wishes,
        price_coverage_percent: exact_percent(total_priced_wishes, total_wish_count),
        wishlist_total_value_cents: total_wishlist_value_cents.min(u128::from(u64::MAX)) as u64,
        wishlist_average_value_cents: exact_average_cents(
            total_wishlist_value_cents,
            total_priced_wishes,
        ),
        wishlist_min_price_cents: min_price_cents,
        wishlist_max_price_cents: max_price_cents,
    };

    let non_viewer_claimed_pool = eligible_wish_count.saturating_sub(viewer_claimed_eligible_count);
    let coordination = if eligible_wish_count == 0 {
        CoordinationOverviewView {
            visibility: CoordinationVisibility::NoEligibleWishes,
            min_aggregate_threshold: MIN_COORDINATION_AGGREGATE_WISHES,
            eligible_wish_count,
            shielded_own_wish_count,
            claimed_wish_count: None,
            unclaimed_wish_count: None,
            coverage_percent: None,
        }
    } else if eligible_wish_count < MIN_COORDINATION_AGGREGATE_WISHES
        || non_viewer_claimed_pool < MIN_COORDINATION_AGGREGATE_WISHES
    {
        CoordinationOverviewView {
            visibility: CoordinationVisibility::SuppressedSmallSample,
            min_aggregate_threshold: MIN_COORDINATION_AGGREGATE_WISHES,
            eligible_wish_count,
            shielded_own_wish_count,
            claimed_wish_count: None,
            unclaimed_wish_count: None,
            coverage_percent: None,
        }
    } else {
        let claimed = raw_eligible_claimed_count.min(eligible_wish_count);
        let unclaimed = eligible_wish_count.saturating_sub(claimed);
        CoordinationOverviewView {
            visibility: CoordinationVisibility::Aggregated,
            min_aggregate_threshold: MIN_COORDINATION_AGGREGATE_WISHES,
            eligible_wish_count,
            shielded_own_wish_count,
            claimed_wish_count: Some(claimed),
            unclaimed_wish_count: Some(unclaimed),
            coverage_percent: exact_percent(claimed, eligible_wish_count),
        }
    };

    let mut missing_actions: Vec<MissingActionView> = Vec::new();

    // 1. GroupNeedsMembers (High)
    if totals.member_count <= 1 && totals.pending_member_count == 0 {
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::GroupNeedsMembers,
            severity: MissingActionSeverity::High,
            suggested_tab: StatusActionTab::PeopleFamilies,
            count: 1,
            title: "Invite others to join this circle".to_owned(),
            description: "You are currently the only signed-in member. Share the invite code or add family and friends so everyone can coordinate gifts.".to_owned(),
            affected_targets: Vec::new(),
        });
    }

    // 2. ViewerMissingWishes (High)
    let viewer_acc = user_wishes.get(viewer).copied().unwrap_or_default();
    if viewer_acc.total == 0 {
        let viewer_name = users_map
            .get(viewer)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "You".to_owned());
        let viewer_sg_name = viewer_subgroup_id
            .as_ref()
            .and_then(|sg_id| subgroup_names.get(sg_id).copied())
            .map(str::to_owned);
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::ViewerMissingWishes,
            severity: MissingActionSeverity::High,
            suggested_tab: StatusActionTab::MyWishlist,
            count: 1,
            title: "Your personal wishlist is still empty".to_owned(),
            description: "Add at least one desired present so friends and family have thoughtful ideas to pick from.".to_owned(),
            affected_targets: vec![MissingActionTargetView {
                kind: MissingActionTargetKind::AccountUser,
                id: viewer.as_str().to_owned(),
                name: viewer_name,
                subgroup_name: viewer_sg_name,
            }],
        });
    }

    // 3. MembersMissingWishes (Medium)
    let mut other_members_without_wishes: Vec<MissingActionTargetView> = subgroup_views
        .iter()
        .flat_map(|sg| sg.members.iter())
        .chain(unassigned_view.members.iter())
        .filter(|m| !m.is_viewer && !m.has_wishes)
        .map(|m| MissingActionTargetView {
            kind: MissingActionTargetKind::AccountUser,
            id: m.id.as_str().to_owned(),
            name: m.name.clone(),
            subgroup_name: m
                .subgroup_id
                .as_ref()
                .and_then(|sg_id| subgroup_names.get(sg_id).copied())
                .map(str::to_owned),
        })
        .collect();
    other_members_without_wishes.sort_by_cached_key(|a| (a.name.to_lowercase(), a.id.clone()));
    if !other_members_without_wishes.is_empty() {
        let count = other_members_without_wishes.len();
        let title = if count == 1 {
            "1 circle member hasn't added any wishes yet".to_owned()
        } else {
            format!("{count} circle members haven't added any wishes yet")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::MembersMissingWishes,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::OthersWishlists,
            count,
            title,
            description: "Send a friendly wishlist reminder or help add ideas so nobody is left guessing.".to_owned(),
            affected_targets: other_members_without_wishes,
        });
    }

    // 4. ManagedPersonsMissingWishes (Medium)
    let mut managed_without_wishes: Vec<MissingActionTargetView> = subgroup_views
        .iter()
        .flat_map(|sg| sg.managed_persons.iter())
        .chain(unassigned_view.managed_persons.iter())
        .filter(|mp| !mp.has_wishes)
        .map(|mp| MissingActionTargetView {
            kind: MissingActionTargetKind::ManagedPerson,
            id: mp.id.as_str().to_owned(),
            name: mp.name.clone(),
            subgroup_name: mp
                .subgroup_id
                .as_ref()
                .and_then(|sg_id| subgroup_names.get(sg_id).copied())
                .map(str::to_owned),
        })
        .collect();
    managed_without_wishes.sort_by_cached_key(|a| (a.name.to_lowercase(), a.id.clone()));
    if !managed_without_wishes.is_empty() {
        let count = managed_without_wishes.len();
        let title = if count == 1 {
            "1 non-login person still needs wishlist ideas".to_owned()
        } else {
            format!("{count} non-login people still need wishlist ideas")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::ManagedPersonsMissingWishes,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::OthersWishlists,
            count,
            title,
            description: "Any member of this circle can add wishes for children or relatives who don't sign in.".to_owned(),
            affected_targets: managed_without_wishes,
        });
    }

    // 5. PendingMembersWaiting (Medium)
    let mut pending_targets: Vec<MissingActionTargetView> = subgroup_views
        .iter()
        .flat_map(|sg| sg.pending_members.iter())
        .chain(unassigned_view.pending_members.iter())
        .map(|pm| MissingActionTargetView {
            kind: MissingActionTargetKind::PendingMember,
            id: pm.id.as_str().to_owned(),
            name: pm.name.clone(),
            subgroup_name: pm
                .subgroup_id
                .as_ref()
                .and_then(|sg_id| subgroup_names.get(sg_id).copied())
                .map(str::to_owned),
        })
        .collect();
    pending_targets.sort_by_cached_key(|a| (a.name.to_lowercase(), a.id.clone()));
    if !pending_targets.is_empty() {
        let count = pending_targets.len();
        let title = if count == 1 {
            "1 invited member is waiting to sign in".to_owned()
        } else {
            format!("{count} invited members are waiting to sign in")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::PendingMembersWaiting,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::PeopleFamilies,
            count,
            title,
            description: "They will join automatically as soon as they sign in with Google using their invited email.".to_owned(),
            affected_targets: pending_targets,
        });
    }

    // 6. EmptySubgroups (Medium)
    let empty_subgroup_targets: Vec<MissingActionTargetView> = subgroup_views
        .iter()
        .filter(|sg| sg.is_empty)
        .map(|sg| MissingActionTargetView {
            kind: MissingActionTargetKind::Subgroup,
            id: sg.id.as_str().to_owned(),
            name: sg.name.clone(),
            subgroup_name: None,
        })
        .collect();
    if !empty_subgroup_targets.is_empty() {
        let count = empty_subgroup_targets.len();
        let title = if count == 1 {
            "1 family subgroup has no members assigned".to_owned()
        } else {
            format!("{count} family subgroups have no members assigned")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::EmptySubgroups,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::PeopleFamilies,
            count,
            title,
            description: "Assign members or non-login people to empty families so shared gifts and readiness stay organized.".to_owned(),
            affected_targets: empty_subgroup_targets,
        });
    }

    // 7. SubgroupsMissingWishes (Medium — strictly disjoint from EmptySubgroups)
    let subgroups_without_wishes_targets: Vec<MissingActionTargetView> = subgroup_views
        .iter()
        .filter(|sg| !sg.is_empty && sg.active_people_count > 0 && !sg.has_wishes)
        .map(|sg| MissingActionTargetView {
            kind: MissingActionTargetKind::Subgroup,
            id: sg.id.as_str().to_owned(),
            name: sg.name.clone(),
            subgroup_name: None,
        })
        .collect();
    if !subgroups_without_wishes_targets.is_empty() {
        let count = subgroups_without_wishes_targets.len();
        let title = if count == 1 {
            "1 family subgroup has zero wishes yet".to_owned()
        } else {
            format!("{count} family subgroups have zero wishes yet")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::SubgroupsMissingWishes,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::OthersWishlists,
            count,
            title,
            description: "Neither personal nor shared family wishes have been added for these households yet.".to_owned(),
            affected_targets: subgroups_without_wishes_targets,
        });
    }

    // 8. UnclaimedOthersWishes (Medium — strictly gated on Aggregated & zero affected_targets)
    if coordination.visibility == CoordinationVisibility::Aggregated
        && let Some(unclaimed) = coordination.unclaimed_wish_count
        && unclaimed > 0
    {
        let title = if unclaimed == 1 {
            "1 wish across others is still open".to_owned()
        } else {
            format!("{unclaimed} wishes across others are still open")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::UnclaimedOthersWishes,
            severity: MissingActionSeverity::Medium,
            suggested_tab: StatusActionTab::OthersWishlists,
            count: unclaimed,
            title,
            description: "Aggregated count across other people's wishlists (excluding your own Surprise-Shielded wishes and never disclosing individual bought gifts).".to_owned(),
            affected_targets: Vec::new(),
        });
    }

    // 9. UnassignedPeople (Low)
    if totals.subgroup_count > 0 && totals.unassigned_active_people_count > 0 {
        let mut unassigned_targets: Vec<MissingActionTargetView> = unassigned_view
            .members
            .iter()
            .map(|m| MissingActionTargetView {
                kind: MissingActionTargetKind::AccountUser,
                id: m.id.as_str().to_owned(),
                name: m.name.clone(),
                subgroup_name: None,
            })
            .chain(
                unassigned_view
                    .managed_persons
                    .iter()
                    .map(|mp| MissingActionTargetView {
                        kind: MissingActionTargetKind::ManagedPerson,
                        id: mp.id.as_str().to_owned(),
                        name: mp.name.clone(),
                        subgroup_name: None,
                    }),
            )
            .collect();
        unassigned_targets.sort_by_cached_key(|a| {
            let kind_rank = match a.kind {
                MissingActionTargetKind::AccountUser => 0u8,
                MissingActionTargetKind::ManagedPerson => 1u8,
                MissingActionTargetKind::PendingMember => 2u8,
                MissingActionTargetKind::Subgroup => 3u8,
            };
            (a.name.to_lowercase(), kind_rank, a.id.clone())
        });
        let count = unassigned_targets.len();
        let title = if count == 1 {
            "1 person is not assigned to a family".to_owned()
        } else {
            format!("{count} people are not assigned to a family")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::UnassignedPeople,
            severity: MissingActionSeverity::Low,
            suggested_tab: StatusActionTab::PeopleFamilies,
            count,
            title,
            description: "Assign everyone into a family subgroup if you want household grouping across the whole circle.".to_owned(),
            affected_targets: unassigned_targets,
        });
    }

    // 10. ViewerWishesMissingPrice (Low — scoped strictly to viewer's personal wishes so it never
    // contradicts ViewerMissingWishes when personal wishlist is empty)
    let viewer_personal_unpriced = viewer_acc.unpriced;
    if viewer_personal_unpriced > 0 {
        let title = if viewer_personal_unpriced == 1 {
            "1 of your wishes is missing a price".to_owned()
        } else {
            format!("{viewer_personal_unpriced} of your wishes are missing a price")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::ViewerWishesMissingPrice,
            severity: MissingActionSeverity::Low,
            suggested_tab: StatusActionTab::MyWishlist,
            count: viewer_personal_unpriced,
            title,
            description: "Adding optional prices helps others plan their own private shopping budgets.".to_owned(),
            affected_targets: Vec::new(),
        });
    }

    // 11. OthersWishesMissingPrice (Low)
    if others_unpriced_wish_count > 0 {
        let title = if others_unpriced_wish_count == 1 {
            "1 wish from others has no price listed".to_owned()
        } else {
            format!("{others_unpriced_wish_count} wishes from others have no price listed")
        };
        missing_actions.push(MissingActionView {
            kind: MissingActionKind::OthersWishesMissingPrice,
            severity: MissingActionSeverity::Low,
            suggested_tab: StatusActionTab::OthersWishlists,
            count: others_unpriced_wish_count,
            title,
            description: "Optional catalog prices make it easier to compare gift ideas at a glance.".to_owned(),
            affected_targets: Vec::new(),
        });
    }

    let missing_action_count = missing_actions.len();
    let high_priority_action_count = missing_actions
        .iter()
        .filter(|a| a.severity == MissingActionSeverity::High)
        .count();

    Ok(GroupStatusView {
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        group_description: group.description.clone(),
        currency: group.currency.clone(),
        viewer_is_admin: admin_ids.contains(viewer),
        viewer_is_creator: viewer == &group.created_by,
        totals,
        coordination,
        subgroups: subgroup_views,
        unassigned: unassigned_view,
        missing_actions,
        missing_action_count,
        high_priority_action_count,
    })
}


/// CNIL 6-month (180-day) maximum consent validity window.
pub const CONSENT_TTL_DAYS: i64 = 180;

/// Supported UI & legal-notice locales (including Arabic RTL).
pub const SUPPORTED_LOCALES: [&str; 6] = ["en", "es", "ca", "fr", "de", "ar"];

/// Normalizes an optional locale tag (e.g., `"es-ES"`, `"ca_ES"`, `"ar-SA"`) to one of
/// `SUPPORTED_LOCALES`, defaulting to `"en"`.
pub fn normalize_locale(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "en".to_owned();
    };
    let lower = candidate.to_ascii_lowercase().replace('_', "-");
    let primary = lower.split('-').next().unwrap_or("");
    if SUPPORTED_LOCALES.contains(&primary) {
        primary.to_owned()
    } else {
        "en".to_owned()
    }
}

/// Parses an HTTP `Accept-Language` header (RFC 9110) with `q` quality weights and selects
/// the highest-priority supported locale, defaulting to `"en"`.
pub fn parse_accept_language(header: Option<&str>) -> String {
    let Some(raw) = header.map(str::trim).filter(|s| !s.is_empty()) else {
        return "en".to_owned();
    };

    let mut weighted: Vec<(u16, usize, &'static str)> = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let mut segments = part.split(';');
        let tag = segments.next().unwrap_or("").trim();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let mut q_milli: u16 = 1000;
        let mut valid_q = true;
        for param in segments {
            let param = param.trim();
            if let Some(val) = param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="))
            {
                match val.trim().parse::<f32>() {
                    Ok(q) if (0.0..=1.0).contains(&q) => {
                        q_milli = (q * 1000.0).round() as u16;
                    }
                    _ => {
                        valid_q = false;
                    }
                }
            }
        }
        if !valid_q || q_milli == 0 {
            continue;
        }

        let lower = tag.to_ascii_lowercase().replace('_', "-");
        let primary = lower.split('-').next().unwrap_or("");
        if let Some(&supported) = SUPPORTED_LOCALES.iter().find(|&&loc| loc == primary) {
            weighted.push((q_milli, idx, supported));
        }
    }

    weighted.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    weighted
        .first()
        .map(|(_, _, loc)| (*loc).to_owned())
        .unwrap_or_else(|| "en".to_owned())
}

/// Enforces COPPA & GDPR Art. 8 data minimization and parental consent rules for child/minor
/// non-login managed profiles.
pub fn validate_managed_person_coppa(
    is_minor: bool,
    email: Option<&str>,
    parental_consent_attested: bool,
) -> Result<(), DomainError> {
    if !is_minor {
        return Ok(());
    }
    if email.is_some_and(|e| !e.trim().is_empty()) {
        return Err(DomainError::ValidationError(
            "COPPA / GDPR Art. 8: email addresses cannot be stored for children/minors.".to_owned(),
        ));
    }
    if !parental_consent_attested {
        return Err(DomainError::ValidationError(
            "Parental/guardian consent attestation is required to create a child/minor profile."
                .to_owned(),
        ));
    }
    Ok(())
}

/// Resolves effective `(preferences, external_media, gpc_applied)` consent values.
///
/// GLOBAL PRIVACY CONTROL (CCPA/CPRA & EU ePrivacy):
/// When `gpc_signal` is `true`, non-essential consent categories are unconditionally
/// suppressed to `(false, false, true)` regardless of requested toggles.
pub fn resolve_consent_update(
    requested_preferences: bool,
    requested_external_media: bool,
    gpc_signal: bool,
) -> (bool, bool, bool) {
    if gpc_signal {
        (false, false, true)
    } else {
        (requested_preferences, requested_external_media, false)
    }
}

/// Validates exact typed confirmation phrase for GDPR Art. 17 account erasure.
pub fn validate_account_erasure_confirmation(confirm: &str) -> Result<(), DomainError> {
    if confirm != "DELETE MY ACCOUNT" {
        return Err(DomainError::ValidationError(
            "Account erasure requires exact confirmation text \"DELETE MY ACCOUNT\".".to_owned(),
        ));
    }
    Ok(())
}

/// Outcome of removing an erased user from a `Group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupErasureOutcome {
    /// No members remain; caller must delete all group presents, budgets, avatars, and the group itself.
    DeletedEmptyGroup,
    /// At least one member remains; creator ownership and dangling creator references were
    /// reassigned to `new_creator` (preferring an existing co-admin), and `removed_avatar_ids`
    /// lists all group-owned avatar blobs removed for the erased user (member override + matched pending invites).
    RetainedWithTransfer {
        new_creator: UserId,
        removed_avatar_ids: Vec<crate::domain::ids::AvatarId>,
    },
}

/// Pure domain transition for GDPR Art. 17 erasure of `actor` from `group`.
///
/// INVARIANTS:
/// - Removes `actor` from `member_ids`, `member_subgroups`, `member_contact_emails`,
///   `member_avatars`, `admin_ids`, and `admin_reveal_own_claims`.
/// - Removes any `PendingMember` whose email matches `actor_email` (case-insensitively)
///   and collects any attached `avatar_id`s into `removed_avatar_ids`.
/// - If `member_ids` becomes empty, returns `DeletedEmptyGroup`.
/// - Otherwise, if `group.created_by == *actor`, transfers `created_by` to the FIRST remaining
///   admin in `admin_ids` who is still in `member_ids` (or else `member_ids[0]`), and ensures
///   `admin_ids` contains the new creator.
/// - Scrubs `created_by == *actor` on remaining `subgroups` and `managed_persons`, and
///   `added_by == *actor` on remaining `pending_members`, leaving zero dangling references.
pub fn apply_erase_user_from_group(
    group: &mut Group,
    actor: &UserId,
    actor_email: &str,
) -> GroupErasureOutcome {
    let mut removed_avatar_set: BTreeSet<crate::domain::ids::AvatarId> = BTreeSet::new();

    group.member_ids.retain(|id| id != actor);
    group.member_subgroups.remove(actor);
    group.member_contact_emails.remove(actor);
    if let Some(aid) = group.member_avatars.remove(actor) {
        removed_avatar_set.insert(aid);
    }
    group.admin_ids.retain(|id| id != actor);
    group.admin_reveal_own_claims.remove(actor);

    let trimmed_email = actor_email.trim();
    if !trimmed_email.is_empty() {
        let mut retained = Vec::with_capacity(group.pending_members.len());
        for pm in group.pending_members.drain(..) {
            if pm.email.eq_ignore_ascii_case(trimmed_email) {
                if let Some(aid) = pm.avatar_id {
                    removed_avatar_set.insert(aid);
                }
            } else {
                retained.push(pm);
            }
        }
        group.pending_members = retained;
    }

    if group.member_ids.is_empty() {
        return GroupErasureOutcome::DeletedEmptyGroup;
    }

    if group.created_by == *actor {
        let new_creator = group
            .admin_ids
            .iter()
            .find(|id| group.member_ids.contains(id))
            .cloned()
            .unwrap_or_else(|| group.member_ids[0].clone());
        group.created_by = new_creator.clone();
        if !group.admin_ids.contains(&new_creator) {
            group.admin_ids.push(new_creator);
        }
    }

    let replacement = group.created_by.clone();
    for sg in &mut group.subgroups {
        if sg.created_by == *actor {
            sg.created_by = replacement.clone();
        }
    }
    for mp in &mut group.managed_persons {
        if mp.created_by == *actor {
            mp.created_by = replacement.clone();
        }
    }
    for pm in &mut group.pending_members {
        if pm.added_by == *actor {
            pm.added_by = replacement.clone();
        }
    }

    GroupErasureOutcome::RetainedWithTransfer {
        new_creator: replacement,
        removed_avatar_ids: removed_avatar_set.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ids::{GroupId, InviteCode, ManagedPersonId, PresentId};

    fn sample_group(members: &[&str]) -> Group {
        Group {
            id: GroupId::new("grp-1"),
            name: "Family".to_owned(),
            description: String::new(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("GIFT-AAAA-BBBB"),
            created_by: UserId::new("alice"),
            member_ids: members.iter().map(|m| UserId::new(*m)).collect(),
            admin_ids: vec![UserId::new("alice")],
            pending_members: Vec::new(),
            admin_reveal_own_claims: std::collections::BTreeSet::new(),
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: Utc::now(),
        }
    }

    fn sample_present(recipient: &str) -> Present {
        let now = Utc::now();
        Present {
            id: PresentId::new("pres-1"),
            group_id: GroupId::new("grp-1"),
            recipient_id: UserId::new(recipient),
            recipient_target: None,
            created_by: Some(UserId::new(recipient)),
            name: "Espresso Machine".to_owned(),
            description: "Stainless steel dual boiler".to_owned(),
            url: "https://shop.example.com/espresso".to_owned(),
            image_url: Some("https://shop.example.com/espresso.jpg".to_owned()),
            price_cents: Some(49_999),
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn recipient_projection_non_interference() {
        let group = sample_group(&["alice", "bob"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let now = Utc::now();

        let unclaimed = sample_present("alice");
        let mut claimed_and_purchased = unclaimed.clone();
        claimed_and_purchased.claimed_by = Some(bob);
        claimed_and_purchased.claimed_at = Some(now);
        claimed_and_purchased.purchased = true;

        let view1 = project_for_recipient(&unclaimed, &alice, &group, "Alice".to_owned()).unwrap();
        let view2 =
            project_for_recipient(&claimed_and_purchased, &alice, &group, "Alice".to_owned())
                .unwrap();

        assert_eq!(view1, view2);
        let json = serde_json::to_string(&view2).unwrap();
        assert!(!json.contains("claimed"));
        assert!(!json.contains("purchased"));
        assert!(!json.contains("bob"));
    }

    #[test]
    fn recipient_cannot_view_group_projection_of_own_present() {
        let group = sample_group(&["alice", "bob"]);
        let present = sample_present("alice");
        let err = project_for_group_member(
            &present,
            &UserId::new("alice"),
            &group,
            "Alice".to_owned(),
            None,
            &HashMap::new(),
        )
        .unwrap_err();
        assert_eq!(err, DomainError::SelfActionForbidden);
    }

    #[test]
    fn claim_oracle_resistance_for_recipient() {
        let group = sample_group(&["alice", "bob"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let now = Utc::now();

        let mut p1 = sample_present("alice");
        let err_unclaimed = apply_claim(&mut p1, &alice, &group, now).unwrap_err();

        let mut p2 = sample_present("alice");
        apply_claim(&mut p2, &bob, &group, now).unwrap();
        let err_claimed = apply_claim(&mut p2, &alice, &group, now).unwrap_err();

        assert_eq!(err_unclaimed, DomainError::SelfActionForbidden);
        assert_eq!(err_claimed, DomainError::SelfActionForbidden);
    }

    #[test]
    fn subgroup_recipient_blindness_and_oracle_resistance() {
        let now = Utc::now();
        let sg_id = SubgroupId::new("sg_couples");
        let mut group = sample_group(&["alice", "bob", "carol"]);
        group.subgroups.push(Subgroup {
            id: sg_id.clone(),
            name: "Alice & Bob Household".to_owned(),
            description: "Shared apartment".to_owned(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.member_subgroups.insert(UserId::new("alice"), sg_id.clone());
        group.member_subgroups.insert(UserId::new("bob"), sg_id.clone());

        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");

        let mut p_unclaimed = sample_present("alice");
        p_unclaimed.recipient_target = Some(RecipientTarget::Subgroup(sg_id.clone()));

        let mut p_claimed = p_unclaimed.clone();
        // Carol (outside subgroup) can claim the subgroup gift
        apply_claim(&mut p_claimed, &carol, &group, now).unwrap();
        assert_eq!(p_claimed.claimed_by, Some(carol.clone()));

        // Both Alice AND Bob are subgroup co-members -> both are recipients!
        assert!(is_present_recipient(&p_unclaimed, &alice, &group));
        assert!(is_present_recipient(&p_unclaimed, &bob, &group));
        assert!(!is_present_recipient(&p_unclaimed, &carol, &group));

        // Neither Alice nor Bob can see GroupPresentView
        assert_eq!(
            project_for_group_member(
                &p_claimed,
                &alice,
                &group,
                "Alice & Bob Household".to_owned(),
                None,
                &HashMap::new(),
            )
            .unwrap_err(),
            DomainError::SelfActionForbidden
        );
        assert_eq!(
            project_for_group_member(
                &p_claimed,
                &bob,
                &group,
                "Alice & Bob Household".to_owned(),
                None,
                &HashMap::new(),
            )
            .unwrap_err(),
            DomainError::SelfActionForbidden
        );

        // Recipient projection for Bob is 100% blind (identical unclaimed vs claimed)
        let blind1 = project_for_recipient(
            &p_unclaimed,
            &bob,
            &group,
            "Alice & Bob Household".to_owned(),
        )
        .unwrap();
        let blind2 = project_for_recipient(
            &p_claimed,
            &bob,
            &group,
            "Alice & Bob Household".to_owned(),
        )
        .unwrap();
        assert_eq!(blind1, blind2);

        // Oracle resistance: Bob gets identical SelfActionForbidden on unclaimed & claimed!
        for mut target in [p_unclaimed.clone(), p_claimed.clone()] {
            assert_eq!(
                apply_claim(&mut target, &bob, &group, now).unwrap_err(),
                DomainError::SelfActionForbidden
            );
            assert_eq!(
                apply_unclaim(&mut target, &bob, &group).unwrap_err(),
                DomainError::SelfActionForbidden
            );
            assert_eq!(
                apply_mark_purchased(&mut target, &bob, &group, true).unwrap_err(),
                DomainError::SelfActionForbidden
            );
        }
    }

    #[test]
    fn subgroup_assignment_conflicts_when_member_claimed_subgroup_present() {
        let now = Utc::now();
        let sg_id = SubgroupId::new("sg_smiths");
        let bob = UserId::new("bob");

        let mut p = sample_present("alice");
        p.recipient_target = Some(RecipientTarget::Subgroup(sg_id.clone()));
        p.claimed_by = Some(bob.clone());
        p.claimed_at = Some(now);

        let err = can_assign_member_to_subgroup(&bob, Some(&sg_id), &[p.clone()]).unwrap_err();
        assert!(matches!(err, DomainError::Conflict(_)));

        // Unassigning (None) or assigning to a different subgroup is allowed
        assert!(can_assign_member_to_subgroup(&bob, None, &[p.clone()]).is_ok());
        assert!(
            can_assign_member_to_subgroup(&bob, Some(&SubgroupId::new("sg_other")), &[p]).is_ok()
        );
    }

    #[test]
    fn subgroup_member_cannot_pull_another_user_into_own_subgroup_oracle_guard() {
        let sg_id = SubgroupId::new("sg_rivera");
        let mut group = sample_group(&["alice", "bob", "carol"]);
        group
            .member_subgroups
            .insert(UserId::new("alice"), sg_id.clone());

        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");

        // Alice (inside sg_rivera) cannot assign Bob or Carol into sg_rivera -> SelfActionForbidden
        assert_eq!(
            ensure_assign_subgroup_oracle_safe(&alice, &bob, Some(&sg_id), &group).unwrap_err(),
            DomainError::SelfActionForbidden
        );
        assert_eq!(
            ensure_assign_subgroup_oracle_safe(&alice, &carol, Some(&sg_id), &group).unwrap_err(),
            DomainError::SelfActionForbidden
        );

        // Self-assignment or assignment by someone OUTSIDE sg_rivera is permitted by this guard
        assert!(ensure_assign_subgroup_oracle_safe(&bob, &bob, Some(&sg_id), &group).is_ok());
        assert!(ensure_assign_subgroup_oracle_safe(&carol, &bob, Some(&sg_id), &group).is_ok());
        // Unassigning is permitted
        assert!(ensure_assign_subgroup_oracle_safe(&alice, &bob, None, &group).is_ok());
    }

    #[test]
    fn unclaim_and_purchase_oracle_resistance_for_recipient() {
        let group = sample_group(&["alice", "bob"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let now = Utc::now();

        let mut unclaimed = sample_present("alice");
        let mut claimed = sample_present("alice");
        apply_claim(&mut claimed, &bob, &group, now).unwrap();

        assert_eq!(
            apply_unclaim(&mut unclaimed, &alice, &group).unwrap_err(),
            DomainError::SelfActionForbidden
        );
        assert_eq!(
            apply_unclaim(&mut claimed, &alice, &group).unwrap_err(),
            DomainError::SelfActionForbidden
        );
        assert_eq!(
            apply_mark_purchased(&mut unclaimed, &alice, &group, true).unwrap_err(),
            DomainError::SelfActionForbidden
        );
        assert_eq!(
            apply_mark_purchased(&mut claimed, &alice, &group, true).unwrap_err(),
            DomainError::SelfActionForbidden
        );
    }

    #[test]
    fn claim_lifecycle_and_double_claim_rejection() {
        let group = sample_group(&["alice", "bob", "carol"]);
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");
        let outsider = UserId::new("mallory");
        let now = Utc::now();
        let mut present = sample_present("alice");

        assert_eq!(
            apply_claim(&mut present, &outsider, &group, now).unwrap_err(),
            DomainError::NotGroupMember
        );

        apply_claim(&mut present, &bob, &group, now).unwrap();
        assert_eq!(present.claimed_by, Some(bob.clone()));
        assert!(!present.purchased);

        assert_eq!(
            apply_claim(&mut present, &carol, &group, now).unwrap_err(),
            DomainError::AlreadyClaimed
        );

        assert_eq!(
            apply_mark_purchased(&mut present, &carol, &group, true).unwrap_err(),
            DomainError::NotClaimer
        );
        assert_eq!(
            apply_unclaim(&mut present, &carol, &group).unwrap_err(),
            DomainError::NotClaimer
        );

        apply_mark_purchased(&mut present, &bob, &group, true).unwrap();
        assert!(present.purchased);

        apply_unclaim(&mut present, &bob, &group).unwrap();
        assert_eq!(present.claimed_by, None);
        assert_eq!(present.claimed_at, None);
        assert!(!present.purchased);

        apply_claim(&mut present, &carol, &group, now).unwrap();
        assert_eq!(present.claimed_by, Some(carol));
    }

    #[test]
    fn exact_shares_for_every_group_size_and_remainder() {
        // Check the production implementation against the properties of Theorem 70.
        let mut present = sample_present("alice");
        present.claimed_by = Some(UserId::new("lead"));
        for size in 1..=MAX_MEMBERS_PER_GROUP {
            present.co_buyers = Some((1..size).map(|i| UserId::new(i.to_string())).collect());
            for price in (0..size as u64).chain([49_999, MAX_PRICE_CENTS, u64::MAX]) {
                present.price_cents = Some(price);
                let shares: Vec<_> = present
                    .buyers()
                    .map(|id| present.share_cents(id).unwrap())
                    .collect();
                assert_eq!(shares.len(), size);
                assert_eq!(shares.iter().sum::<u64>(), price);
                assert!(shares.is_sorted_by(|a, b| a >= b));
                assert!(shares[0] - shares[size - 1] <= 1);
            }
        }
        assert_eq!(present.share_cents(&UserId::new("alice")), None);
    }

    #[test]
    fn email_currency_and_price_validators() {
        // Optional emails
        assert_eq!(validate_optional_email(None).unwrap(), None);
        assert_eq!(validate_optional_email(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_optional_email(Some("  Alice+Gifts@Example.COM ")).unwrap(),
            Some("alice+gifts@example.com".to_owned())
        );

        for bad in [
            "not-an-email",
            "a@b",
            "a@b.c",
            "a..b@example.com",
            ".a@example.com",
            "a.@example.com",
            "a@-example.com",
            "a@example-.com",
            "a b@example.com",
            "a@@example.com",
            "@example.com",
            "a@example..com",
        ] {
            assert!(
                validate_optional_email(Some(bad)).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        // Currencies
        assert_eq!(validate_currency(None).unwrap(), "EUR");
        assert_eq!(validate_currency(Some("")).unwrap(), "EUR");
        assert_eq!(validate_currency(Some("usd")).unwrap(), "USD");
        assert_eq!(validate_currency(Some(" gbp ")).unwrap(), "GBP");
        assert!(validate_currency(Some("JPY")).is_err());
        assert!(validate_currency(Some("BTC")).is_err());

        // Prices
        assert_eq!(validate_price_cents(None).unwrap(), None);
        assert_eq!(validate_price_cents(Some(0)).unwrap(), Some(0));
        assert_eq!(
            validate_price_cents(Some(MAX_PRICE_CENTS)).unwrap(),
            Some(MAX_PRICE_CENTS)
        );
        assert!(validate_price_cents(Some(MAX_PRICE_CENTS + 1)).is_err());
    }

    #[test]
    fn budget_partition_preserves_sum_and_purchased_le_committed() {
        let now = Utc::now();
        let sg_a = SubgroupId::new("sg_a");
        let sg_b = SubgroupId::new("sg_b");
        let mp_kid = ManagedPersonId::new("mp_kid");

        let mut group = sample_group(&["alice", "bob", "carol", "dave"]);
        group.subgroups.push(Subgroup {
            id: sg_a.clone(),
            name: "Alpha Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.subgroups.push(Subgroup {
            id: sg_b.clone(),
            name: "Beta Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group
            .member_subgroups
            .insert(UserId::new("bob"), sg_a.clone());
        group.managed_persons.push(ManagedPerson {
            id: mp_kid.clone(),
            name: "Little Leo".to_owned(),
            email: None,
            notes: "Age 6".to_owned(),
            subgroup_id: Some(sg_a.clone()),
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("bob"),
            created_at: now,
        });

        let alice = UserId::new("alice");

        // Present 1: for Bob (in sg_a), 50.00 EUR, purchased
        let mut p1 = sample_present("bob");
        p1.id = PresentId::new("p1");
        p1.price_cents = Some(5_000);
        p1.claimed_by = Some(alice.clone());
        p1.purchased = true;

        // Present 2: for Little Leo (managed person in sg_a), 38.00 EUR, not purchased
        let mut p2 = sample_present("bob");
        p2.id = PresentId::new("p2");
        p2.recipient_target = Some(RecipientTarget::ManagedPerson(mp_kid));
        p2.price_cents = Some(3_800);
        p2.claimed_by = Some(alice.clone());
        p2.purchased = false;

        // Present 3: shared gift for sg_b, 120.00 EUR, purchased
        let mut p3 = sample_present("carol");
        p3.id = PresentId::new("p3");
        p3.recipient_target = Some(RecipientTarget::Subgroup(sg_b.clone()));
        p3.price_cents = Some(12_000);
        p3.claimed_by = Some(alice.clone());
        p3.purchased = true;

        // Present 4: for Dave (unassigned), 25.00 EUR, not purchased
        let mut p4 = sample_present("dave");
        p4.id = PresentId::new("p4");
        p4.price_cents = Some(2_500);
        p4.claimed_by = Some(alice.clone());
        p4.purchased = false;

        // Present 5: for Dave (unassigned), unpriced, claimed by Alice
        let mut p5 = sample_present("dave");
        p5.id = PresentId::new("p5");
        p5.price_cents = None;
        p5.claimed_by = Some(alice.clone());
        p5.purchased = false;

        // Present 6: claimed by Carol (must NOT count in Alice's budget)
        let mut p6 = sample_present("dave");
        p6.id = PresentId::new("p6");
        p6.price_cents = Some(99_999);
        p6.claimed_by = Some(UserId::new("carol"));
        p6.purchased = true;

        let mut subgroup_budgets = BTreeMap::new();
        subgroup_budgets.insert(sg_a.clone(), 10_000); // committed = 8_800 -> 88% -> Near
        subgroup_budgets.insert(sg_b.clone(), 10_000); // committed = 12_000 -> Over

        let plan = BudgetPlan {
            group_id: group.id.clone(),
            user_id: alice.clone(),
            total_budget_cents: Some(30_000), // committed = 23_300 -> Under (77.6%)
            subgroup_budgets,
            updated_at: now,
        };

        let summary =
            compute_budget_summary(&group, &alice, &[p1, p2, p3, p4, p5, p6], Some(&plan));

        let sum_sg_committed: u64 = summary.subgroups.iter().map(|s| s.committed_cents).sum();
        let sum_sg_purchased: u64 = summary.subgroups.iter().map(|s| s.purchased_cents).sum();
        let sum_sg_items: usize = summary.subgroups.iter().map(|s| s.item_count).sum();

        assert_eq!(
            sum_sg_committed + summary.unassigned.committed_cents,
            summary.total_committed_cents
        );
        assert_eq!(
            sum_sg_purchased + summary.unassigned.purchased_cents,
            summary.total_purchased_cents
        );
        assert_eq!(
            sum_sg_items + summary.unassigned.item_count,
            summary.total_item_count
        );
        assert!(summary.total_purchased_cents <= summary.total_committed_cents);

        assert_eq!(summary.total_committed_cents, 23_300);
        assert_eq!(summary.total_purchased_cents, 17_000);
        assert_eq!(summary.total_remaining_cents, Some(6_700));
        assert_eq!(summary.total_status, BudgetStatus::Under);
        assert_eq!(summary.total_item_count, 5);
        assert_eq!(summary.unpriced_item_count, 1);

        let alpha = summary
            .subgroups
            .iter()
            .find(|s| s.subgroup_id == sg_a)
            .unwrap();
        assert_eq!(alpha.committed_cents, 8_800);
        assert_eq!(alpha.purchased_cents, 5_000);
        assert_eq!(alpha.remaining_cents, Some(1_200));
        assert_eq!(alpha.status, BudgetStatus::Near);

        let beta = summary
            .subgroups
            .iter()
            .find(|s| s.subgroup_id == sg_b)
            .unwrap();
        assert_eq!(beta.committed_cents, 12_000);
        assert_eq!(beta.remaining_cents, Some(-2_000));
        assert_eq!(beta.status, BudgetStatus::Over);

        assert_eq!(summary.unassigned.committed_cents, 2_500);
        assert_eq!(summary.unassigned.item_count, 2);
        assert_eq!(summary.unassigned.unpriced_item_count, 1);
    }

    #[test]
    fn url_validation_rejects_dangerous_schemes() {
        assert!(
            validate_present_input("Book", "Nice", "https://example.com/book", None, None).is_ok()
        );
        assert!(
            validate_present_input("Book", "Nice", "http://example.com/book", None, Some(1500))
                .is_ok()
        );

        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "not-a-url",
            "",
        ] {
            assert!(
                validate_present_input("Book", "Nice", bad, None, None).is_err(),
                "expected {bad} to be rejected"
            );
        }

        assert!(
            validate_present_input(
                "Book",
                "Nice",
                "https://example.com/book",
                Some("javascript:evil()"),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn small_disk_anti_flood_limits_enforce_caps() {
        assert!(ensure_user_group_limit(MAX_GROUPS_PER_USER - 1).is_ok());
        assert!(matches!(
            ensure_user_group_limit(MAX_GROUPS_PER_USER),
            Err(DomainError::ValidationError(_))
        ));

        assert!(ensure_group_present_limit(MAX_PRESENTS_PER_GROUP - 1).is_ok());
        assert!(matches!(
            ensure_group_present_limit(MAX_PRESENTS_PER_GROUP),
            Err(DomainError::ValidationError(_))
        ));

        let full_members: Vec<UserId> = (0..MAX_MEMBERS_PER_GROUP)
            .map(|i| UserId::new(format!("usr_{i}")))
            .collect();
        let full_group = Group {
            id: GroupId::new("grp-full"),
            name: "Full Group".to_owned(),
            description: String::new(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("GIFT-FULL-0001"),
            created_by: UserId::new("usr_0"),
            member_ids: full_members,
            admin_ids: vec![UserId::new("usr_0")],
            pending_members: Vec::new(),
            admin_reveal_own_claims: std::collections::BTreeSet::new(),
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: Utc::now(),
        };

        assert!(ensure_group_member_limit(&full_group, &UserId::new("usr_0")).is_ok());
        assert!(matches!(
            ensure_group_member_limit(&full_group, &UserId::new("usr_overflow")),
            Err(DomainError::ValidationError(_))
        ));
    }

    #[test]
    fn delete_group_authorization_allows_only_creator() {
        let group = sample_group(&["alice", "bob"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let mallory = UserId::new("mallory");

        assert!(ensure_can_delete_group(&group, &alice).is_ok());
        assert_eq!(
            ensure_can_delete_group(&group, &bob).unwrap_err(),
            DomainError::Forbidden
        );
        assert_eq!(
            ensure_can_delete_group(&group, &mallory).unwrap_err(),
            DomainError::NotGroupMember
        );
    }

    #[test]
    fn delete_group_confirmation_requires_exact_trimmed_match() {
        let group = sample_group(&["alice", "bob"]); // name = "Family"

        assert!(validate_delete_group_confirmation(&group, "Family").is_ok());
        assert!(validate_delete_group_confirmation(&group, "  Family  ").is_ok());

        for invalid in ["", "   ", "family", "FAMILY", "Family!", "Other Circle"] {
            assert_eq!(
                validate_delete_group_confirmation(&group, invalid).unwrap_err(),
                DomainError::ValidationError(
                    "Type the exact circle name to confirm deletion.".to_owned()
                ),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn delete_group_preview_surprise_shield_non_interference() {
        let now = Utc::now();
        let sg_alice = SubgroupId::new("sg_alice_home");
        let sg_carol = SubgroupId::new("sg_carol_home");
        let mp_leo = ManagedPersonId::new("mp_leo");

        let mut group = sample_group(&["alice", "bob", "carol"]);
        group.subgroups.push(Subgroup {
            id: sg_alice.clone(),
            name: "Alice Household".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.subgroups.push(Subgroup {
            id: sg_carol.clone(),
            name: "Carol Household".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("carol"),
            created_at: now,
        });
        group
            .member_subgroups
            .insert(UserId::new("alice"), sg_alice.clone());
        group
            .member_subgroups
            .insert(UserId::new("carol"), sg_carol.clone());
        group.managed_persons.push(ManagedPerson {
            id: mp_leo.clone(),
            name: "Leo".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: Some(sg_carol.clone()),
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("carol"),
            created_at: now,
        });

        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");

        // 1. Alice's personal wish (recipient = alice)
        let mut p_alice_personal = sample_present("alice");
        p_alice_personal.id = PresentId::new("p_alice_personal");

        // 2. Alice's own subgroup shared wish (recipient = sg_alice -> Alice is a recipient!)
        let mut p_alice_subgroup = sample_present("alice");
        p_alice_subgroup.id = PresentId::new("p_alice_subgroup");
        p_alice_subgroup.recipient_target = Some(RecipientTarget::Subgroup(sg_alice.clone()));

        // 3. Bob's personal wish claimed by Alice -> counts in my_active_claims_count
        let mut p_bob_claimed_by_alice = sample_present("bob");
        p_bob_claimed_by_alice.id = PresentId::new("p_bob_by_alice");
        p_bob_claimed_by_alice.claimed_by = Some(alice.clone());
        p_bob_claimed_by_alice.claimed_at = Some(now);

        // 4. Managed person Leo's wish claimed by Alice -> counts in my_active_claims_count
        let mut p_leo_claimed_by_alice = sample_present("carol");
        p_leo_claimed_by_alice.id = PresentId::new("p_leo_by_alice");
        p_leo_claimed_by_alice.recipient_target = Some(RecipientTarget::ManagedPerson(mp_leo));
        p_leo_claimed_by_alice.claimed_by = Some(alice.clone());
        p_leo_claimed_by_alice.claimed_at = Some(now);

        // 5. Carol's subgroup wish claimed by Bob -> counts in visible_other_claims_count
        let mut p_carol_sg_claimed_by_bob = sample_present("carol");
        p_carol_sg_claimed_by_bob.id = PresentId::new("p_carol_sg_by_bob");
        p_carol_sg_claimed_by_bob.recipient_target =
            Some(RecipientTarget::Subgroup(sg_carol.clone()));
        p_carol_sg_claimed_by_bob.claimed_by = Some(bob.clone());
        p_carol_sg_claimed_by_bob.claimed_at = Some(now);

        // 6. Bob's unclaimed wish -> does not count in claim counts
        let mut p_bob_unclaimed = sample_present("bob");
        p_bob_unclaimed.id = PresentId::new("p_bob_unclaimed");

        // Scenario A: Alice's personal & own-subgroup wishes are UNCLAIMED
        let presents_unclaimed = vec![
            p_alice_personal.clone(),
            p_alice_subgroup.clone(),
            p_bob_claimed_by_alice.clone(),
            p_leo_claimed_by_alice.clone(),
            p_carol_sg_claimed_by_bob.clone(),
            p_bob_unclaimed.clone(),
        ];

        // Scenario B: Alice's personal & own-subgroup wishes are CLAIMED by Bob/Carol
        let mut p_alice_personal_claimed = p_alice_personal.clone();
        p_alice_personal_claimed.claimed_by = Some(bob.clone());
        p_alice_personal_claimed.claimed_at = Some(now);
        let mut p_alice_subgroup_claimed = p_alice_subgroup.clone();
        p_alice_subgroup_claimed.claimed_by = Some(carol.clone());
        p_alice_subgroup_claimed.claimed_at = Some(now);
        let presents_claimed = vec![
            p_alice_personal_claimed.clone(),
            p_alice_subgroup_claimed.clone(),
            p_bob_claimed_by_alice.clone(),
            p_leo_claimed_by_alice.clone(),
            p_carol_sg_claimed_by_bob.clone(),
            p_bob_unclaimed.clone(),
        ];

        // Scenario C: Alice's personal & own-subgroup wishes are CLAIMED AND PURCHASED
        let mut p_alice_personal_purchased = p_alice_personal_claimed;
        p_alice_personal_purchased.purchased = true;
        let mut p_alice_subgroup_purchased = p_alice_subgroup_claimed;
        p_alice_subgroup_purchased.purchased = true;
        let presents_purchased = vec![
            p_alice_personal_purchased,
            p_alice_subgroup_purchased,
            p_bob_claimed_by_alice,
            p_leo_claimed_by_alice,
            p_carol_sg_claimed_by_bob,
            p_bob_unclaimed,
        ];

        let preview_unclaimed =
            compute_delete_group_preview(&group, &alice, &presents_unclaimed).unwrap();
        let preview_claimed =
            compute_delete_group_preview(&group, &alice, &presents_claimed).unwrap();
        let preview_purchased =
            compute_delete_group_preview(&group, &alice, &presents_purchased).unwrap();

        // Non-interference: ALL THREE previews MUST be identical!
        assert_eq!(preview_unclaimed, preview_claimed);
        assert_eq!(preview_claimed, preview_purchased);

        // Verify accurate non-spoiler counts
        assert_eq!(preview_unclaimed.group_id, group.id);
        assert_eq!(preview_unclaimed.group_name, "Family");
        assert_eq!(preview_unclaimed.member_count, 3);
        assert_eq!(preview_unclaimed.managed_person_count, 1);
        assert_eq!(preview_unclaimed.subgroup_count, 2);
        assert_eq!(preview_unclaimed.present_count, 6);
        assert_eq!(preview_unclaimed.my_active_claims_count, 2);
        assert_eq!(preview_unclaimed.visible_other_claims_count, 1);

        // Non-creator member and outsider cannot compute preview
        assert_eq!(
            compute_delete_group_preview(&group, &bob, &presents_unclaimed).unwrap_err(),
            DomainError::Forbidden
        );
        assert_eq!(
            compute_delete_group_preview(&group, &UserId::new("mallory"), &presents_unclaimed)
                .unwrap_err(),
            DomainError::NotGroupMember
        );
    }

    #[test]
    fn resolve_member_email_uses_verified_account_email_and_ignores_directory_overrides() {
        let now = Utc::now();
        let bob_user = User {
            id: UserId::new("bob"),
            google_sub: "sub-bob".to_owned(),
            email: "  Bob@Google.Example  ".to_owned(),
            name: "Bob".to_owned(),
            avatar_url: None,
            custom_avatar_id: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(
            resolve_member_email(&bob_user).as_deref(),
            Some("bob@google.example")
        );

        let invalid_user = User {
            email: "not-an-email".to_owned(),
            ..bob_user
        };
        assert_eq!(resolve_member_email(&invalid_user), None);
    }

    #[test]
    fn auto_mail_preferences_respect_master_and_category_toggles() {
        let now = Utc::now();
        let mut prefs = MailPreferences::default_for(UserId::new("alice"), now);
        assert!(should_deliver_auto_mail(&prefs, MailEventKind::MemberJoined));
        assert!(should_deliver_auto_mail(&prefs, MailEventKind::WishAdded));
        assert!(should_deliver_auto_mail(
            &prefs,
            MailEventKind::WishlistReminder
        ));
        assert!(should_deliver_auto_mail(
            &prefs,
            MailEventKind::ClaimedWishEdited
        ));
        assert!(should_deliver_auto_mail(&prefs, MailEventKind::GroupDeleted));

        prefs.notify_wishlist_updates = false;
        assert!(!should_deliver_auto_mail(&prefs, MailEventKind::WishAdded));
        assert!(!should_deliver_auto_mail(
            &prefs,
            MailEventKind::WishlistReminder
        ));
        assert!(should_deliver_auto_mail(
            &prefs,
            MailEventKind::ClaimReleased
        ));

        prefs.notify_gift_coordination = false;
        assert!(!should_deliver_auto_mail(
            &prefs,
            MailEventKind::ClaimedWishEdited
        ));
        assert!(!should_deliver_auto_mail(
            &prefs,
            MailEventKind::ClaimedWishRemoved
        ));
        assert!(!should_deliver_auto_mail(
            &prefs,
            MailEventKind::ClaimReleased
        ));

        prefs.all_emails_enabled = false;
        assert!(!should_deliver_auto_mail(&prefs, MailEventKind::MemberJoined));
        assert!(!should_deliver_auto_mail(&prefs, MailEventKind::GroupDeleted));
        assert!(!should_deliver_auto_mail(
            &prefs,
            MailEventKind::WishlistReminder
        ));
    }

    #[test]
    fn select_mail_recipients_enforces_surprise_shield_for_personal_and_subgroup_wishes() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "dave", "bob", "carol"]);
        let sg_home = SubgroupId::new("sg-home");
        group.subgroups.push(Subgroup {
            id: sg_home.clone(),
            name: "Alice & Dave".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group
            .member_subgroups
            .insert(UserId::new("alice"), sg_home.clone());
        group
            .member_subgroups
            .insert(UserId::new("dave"), sg_home.clone());

        // Shared subgroup wish for Alice & Dave, claimed by Bob
        let mut shared_wish = sample_present("alice");
        shared_wish.recipient_target = Some(RecipientTarget::Subgroup(sg_home));
        shared_wish.claimed_by = Some(UserId::new("bob"));

        // Alice edits the wish -> ONLY Bob (buyer) receives ClaimedWishEdited
        let edit_recipients = select_mail_recipients_for_present_event(
            &group,
            &shared_wish,
            &UserId::new("alice"),
            MailEventKind::ClaimedWishEdited,
        );
        assert_eq!(edit_recipients, vec![UserId::new("bob")]);

        // Bob unclaims the wish -> ONLY Carol (non-recipient, non-actor) receives ClaimReleased;
        // NEITHER Alice NOR her subgroup co-member Dave may receive it!
        let mut released_wish = shared_wish.clone();
        released_wish.claimed_by = None;
        let release_recipients = select_mail_recipients_for_present_event(
            &group,
            &released_wish,
            &UserId::new("bob"),
            MailEventKind::ClaimReleased,
        );
        assert_eq!(release_recipients, vec![UserId::new("carol")]);

        // Group lifecycle events
        assert_eq!(
            select_mail_recipients_for_group_event(
                &group,
                &UserId::new("bob"),
                MailEventKind::MemberJoined
            ),
            vec![UserId::new("alice")]
        );
        assert_eq!(
            select_mail_recipients_for_group_event(
                &group,
                &UserId::new("alice"),
                MailEventKind::GroupDeleted
            ),
            vec![UserId::new("dave"), UserId::new("bob"), UserId::new("carol")]
        );
    }

    #[test]
    fn sanitize_header_escape_html_note_and_price_display() {
        assert_eq!(
            sanitize_header_text("Hello\r\nBcc: evil@x.com\tWorld", 100),
            "Hello Bcc: evil@x.com World"
        );
        assert_eq!(sanitize_header_text("abcdef", 4), "abcd");
        assert_eq!(
            escape_html(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );
        assert_eq!(validate_optional_note(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_optional_note(Some("  Bring cheer!  ")).unwrap(),
            Some("Bring cheer!".to_owned())
        );
        let too_long = "a".repeat(501);
        assert!(matches!(
            validate_optional_note(Some(&too_long)),
            Err(DomainError::ValidationError(_))
        ));
        assert_eq!(format_price_cents_display(6800, "EUR"), "€68.00");
        assert_eq!(format_price_cents_display(4999, "USD"), "$49.99");
        assert_eq!(format_price_cents_display(3500, "GBP"), "£35.00");
        assert_eq!(format_price_cents_display(5000, "JPY"), "¥5000");
        assert_eq!(format_price_cents_display(1234, "CAD"), "CAD 12.34");
    }

    #[test]
    fn group_admin_roles_creator_protection_and_per_admin_reveal_invariants() {
        let mut group = sample_group(&["alice", "bob", "carol"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");
        let mallory = UserId::new("mallory");

        // Creator is always admin; defaults to hidden
        assert!(group.is_creator(&alice));
        assert!(group.is_admin(&alice));
        assert!(!group.can_reveal_own_claims(&alice));
        assert!(!group.is_admin(&bob));
        assert!(!group.can_reveal_own_claims(&bob));
        assert!(ensure_group_admin(&group, &alice).is_ok());
        assert_eq!(ensure_group_admin(&group, &bob), Err(DomainError::Forbidden));
        assert_eq!(
            ensure_group_admin(&group, &mallory),
            Err(DomainError::NotGroupMember)
        );

        // Non-admin cannot promote or toggle reveal
        assert_eq!(
            apply_set_member_admin(&mut group, &bob, &carol, true),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            apply_set_admin_reveal_own_claims(&mut group, &bob, true),
            Err(DomainError::Forbidden)
        );

        // Creator cannot be demoted
        assert!(matches!(
            apply_set_member_admin(&mut group, &alice, &alice, false),
            Err(DomainError::ValidationError(_))
        ));

        // Creator promotes Bob -> Bob is admin, still hidden by default, still cannot delete group
        apply_set_member_admin(&mut group, &alice, &bob, true).unwrap();
        assert!(group.is_admin(&bob));
        assert!(!group.can_reveal_own_claims(&bob));
        assert_eq!(
            ensure_can_delete_group(&group, &bob),
            Err(DomainError::Forbidden)
        );

        // Bob unhides his own bought presents -> Alice remains hidden (per-admin isolation)
        assert!(apply_set_admin_reveal_own_claims(&mut group, &bob, true).unwrap());
        assert!(group.can_reveal_own_claims(&bob));
        assert!(!group.can_reveal_own_claims(&alice));

        // Demoting Bob atomically clears admin AND reveal_own_claims
        apply_set_member_admin(&mut group, &alice, &bob, false).unwrap();
        assert!(!group.is_admin(&bob));
        assert!(!group.can_reveal_own_claims(&bob));
        assert!(!group.admin_reveal_own_claims.contains(&bob));

        // Re-promoting Bob starts hidden again
        apply_set_member_admin(&mut group, &alice, &bob, true).unwrap();
        assert!(group.is_admin(&bob));
        assert!(!group.can_reveal_own_claims(&bob));
    }

    #[test]
    fn project_for_recipient_wishlist_reveals_only_when_admin_opted_in() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob", "carol"]);
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");

        let mut present = sample_present("alice");
        present.claimed_by = Some(carol.clone());
        present.claimed_at = Some(now);
        present.purchased = true;

        let mut users_map = HashMap::new();
        users_map.insert(
            carol.clone(),
            User {
                id: carol.clone(),
                google_sub: "sub-carol".to_owned(),
                email: "carol@example.com".to_owned(),
                name: "Carol Patel".to_owned(),
                avatar_url: None,
                custom_avatar_id: None,
                created_at: now,
                updated_at: now,
            },
        );

        // Hidden by default -> zero claim/purchased keys
        let hidden = project_for_recipient_wishlist(
            &present,
            &alice,
            &group,
            "Alice".to_owned(),
            &users_map,
        )
        .unwrap();
        assert_eq!(hidden.claimed_by_id, None);
        assert_eq!(hidden.claimed_by_name, None);
        assert_eq!(hidden.purchased, None);
        let hidden_json = serde_json::to_string(&hidden).unwrap();
        assert!(!hidden_json.contains("claimed_by"));
        assert!(!hidden_json.contains("purchased"));

        // Alice enables reveal -> sees Carol Patel & purchased = true
        apply_set_admin_reveal_own_claims(&mut group, &alice, true).unwrap();
        let revealed = project_for_recipient_wishlist(
            &present,
            &alice,
            &group,
            "Alice".to_owned(),
            &users_map,
        )
        .unwrap();
        assert_eq!(revealed.claimed_by_id, Some(carol));
        assert_eq!(revealed.claimed_by_name.as_deref(), Some("Carol Patel"));
        assert_eq!(revealed.purchased, Some(true));

        // Even while revealed, Alice still cannot claim/unclaim/purchase her own present!
        let mut p_copy = present.clone();
        assert_eq!(
            apply_claim(&mut p_copy, &alice, &group, now),
            Err(DomainError::SelfActionForbidden)
        );
        assert_eq!(
            apply_unclaim(&mut p_copy, &alice, &group),
            Err(DomainError::SelfActionForbidden)
        );
        assert_eq!(
            apply_mark_purchased(&mut p_copy, &alice, &group, false),
            Err(DomainError::SelfActionForbidden)
        );

        // Non-admin Bob is always forbidden from viewing Alice's recipient wishlist projection
        assert_eq!(
            project_for_recipient_wishlist(&present, &bob, &group, "Alice".to_owned(), &users_map),
            Err(DomainError::Forbidden)
        );
    }

    #[test]
    fn required_email_and_derived_display_name_helpers() {
        assert_eq!(
            validate_required_email("  Dave.Smith@Example.COM ").unwrap(),
            "dave.smith@example.com"
        );
        assert!(validate_required_email("   ").is_err());
        assert_eq!(
            derive_display_name_from_email("dave.smith@example.com"),
            "Dave Smith"
        );
        assert_eq!(
            derive_display_name_from_email("jane_doe-2@example.com"),
            "Jane Doe 2"
        );
    }

    fn make_test_user(id: &str, name: &str) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(id),
            google_sub: format!("sub-{id}"),
            email: format!("{id}@example.com"),
            name: name.to_owned(),
            avatar_url: None,
            custom_avatar_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_present_for(
        id: &str,
        group_id: &str,
        target: RecipientTarget,
        price_cents: Option<u64>,
        claimed_by: Option<&str>,
        purchased: bool,
    ) -> Present {
        let now = Utc::now();
        let recipient_id = match &target {
            RecipientTarget::AccountUser(uid) => uid.clone(),
            _ => UserId::new("alice"),
        };
        Present {
            id: PresentId::new(id),
            group_id: GroupId::new(group_id),
            recipient_id,
            recipient_target: Some(target),
            created_by: Some(UserId::new("alice")),
            name: format!("Wish {id}"),
            description: "Gift note".to_owned(),
            url: format!("https://shop.example.com/{id}"),
            image_url: None,
            price_cents,
            claimed_by: claimed_by.map(UserId::new),
            co_buyers: None,
            claimed_at: claimed_by.map(|_| now),
            purchased,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn group_status_rejects_non_members_and_handles_solo_circle() {
        let group = sample_group(&["alice"]);
        let mut users = HashMap::new();
        users.insert(UserId::new("alice"), make_test_user("alice", "Alice"));

        assert_eq!(
            compute_group_status(&group, &UserId::new("outsider"), &users, &[]),
            Err(DomainError::NotGroupMember)
        );

        let status = compute_group_status(&group, &UserId::new("alice"), &users, &[]).unwrap();
        assert_eq!(status.totals.member_count, 1);
        assert_eq!(status.totals.active_people_count, 1);
        assert_eq!(status.totals.total_wish_count, 0);
        assert_eq!(status.totals.subgroup_assignment_percent, None);
        assert_eq!(
            status.coordination.visibility,
            CoordinationVisibility::NoEligibleWishes
        );
        assert_eq!(status.coordination.claimed_wish_count, None);
        assert_eq!(status.coordination.unclaimed_wish_count, None);
        assert_eq!(status.coordination.coverage_percent, None);

        let kinds: Vec<MissingActionKind> =
            status.missing_actions.iter().map(|a| a.kind).collect();
        assert_eq!(
            kinds,
            vec![
                MissingActionKind::GroupNeedsMembers,
                MissingActionKind::ViewerMissingWishes,
            ]
        );
        assert_eq!(status.high_priority_action_count, 2);
    }

    #[test]
    fn group_status_unconditional_surprise_shield_and_zero_bought_gift_disclosure() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob", "carol", "dave"]);
        let sg_a = SubgroupId::new("sg-a");
        let sg_b = SubgroupId::new("sg-b");
        group.subgroups.push(Subgroup {
            id: sg_a.clone(),
            name: "Rivera Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.subgroups.push(Subgroup {
            id: sg_b.clone(),
            name: "Chen Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group
            .member_subgroups
            .insert(UserId::new("alice"), sg_a.clone());
        group
            .member_subgroups
            .insert(UserId::new("bob"), sg_b.clone());
        group
            .member_subgroups
            .insert(UserId::new("carol"), sg_b.clone());
        // Even if Alice (creator/admin) opted into reveal_own_claims on My Wishlist,
        // Group Status MUST remain unconditionally Surprise-Shielded!
        group.admin_reveal_own_claims.insert(UserId::new("alice"));

        let mut users = HashMap::new();
        for (id, name) in [
            ("alice", "Alice Rivera"),
            ("bob", "Bob Chen"),
            ("carol", "Carol Chen"),
            ("dave", "Dave Ortiz"),
        ] {
            users.insert(UserId::new(id), make_test_user(id, name));
        }

        // Base presents: Alice personal + Alice subgroup shared + 3 wishes from others
        let base_presents = vec![
            make_present_for(
                "p-alice-1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("alice")),
                Some(5000),
                None,
                false,
            ),
            make_present_for(
                "p-sga-1",
                "grp-1",
                RecipientTarget::Subgroup(sg_a.clone()),
                Some(12000),
                None,
                false,
            ),
            make_present_for(
                "p-bob-1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(3000),
                Some("carol"),
                false,
            ),
            make_present_for(
                "p-carol-1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("carol")),
                Some(4500),
                None,
                false,
            ),
            make_present_for(
                "p-dave-1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("dave")),
                Some(6000),
                Some("bob"),
                false,
            ),
        ];

        // 1. Surprise Shield Non-Interference: claim & purchase Alice's personal AND shared subgroup wish
        let mut shielded_mutated = base_presents.clone();
        shielded_mutated[0].claimed_by = Some(UserId::new("bob"));
        shielded_mutated[0].purchased = true;
        shielded_mutated[1].claimed_by = Some(UserId::new("carol"));
        shielded_mutated[1].purchased = true;

        let alice_base =
            compute_group_status(&group, &UserId::new("alice"), &users, &base_presents).unwrap();
        let alice_after_shielded_buys =
            compute_group_status(&group, &UserId::new("alice"), &users, &shielded_mutated).unwrap();
        assert_eq!(
            alice_base, alice_after_shielded_buys,
            "Claiming/purchasing viewer's own personal or subgroup wishes MUST produce byte-for-byte identical GroupStatusView even when admin reveal_own_claims is enabled"
        );
        assert_eq!(alice_base.coordination.shielded_own_wish_count, 2);
        assert_eq!(alice_base.coordination.eligible_wish_count, 3);
        assert_eq!(
            alice_base.coordination.visibility,
            CoordinationVisibility::Aggregated
        );
        assert_eq!(alice_base.coordination.claimed_wish_count, Some(2));
        assert_eq!(alice_base.coordination.unclaimed_wish_count, Some(1));
        assert_eq!(alice_base.coordination.coverage_percent, Some(67));

        // 2. Purchased-State Non-Interference: mark non-recipient claimed wishes as purchased
        let mut purchased_mutated = base_presents.clone();
        purchased_mutated[2].purchased = true;
        purchased_mutated[4].purchased = true;
        let alice_after_other_purchases =
            compute_group_status(&group, &UserId::new("alice"), &users, &purchased_mutated)
                .unwrap();
        assert_eq!(
            alice_base, alice_after_other_purchases,
            "Toggling purchased on ANY present MUST produce byte-for-byte identical GroupStatusView"
        );

        // 3. Buyer-Identity Anonymity: swap buyer on Bob's wish from Carol to Dave
        let mut buyer_swapped = base_presents.clone();
        buyer_swapped[2].claimed_by = Some(UserId::new("dave"));
        let alice_after_buyer_swap =
            compute_group_status(&group, &UserId::new("alice"), &users, &buyer_swapped).unwrap();
        assert_eq!(
            alice_base, alice_after_buyer_swap,
            "Swapping buyer identity on a claimed wish MUST produce byte-for-byte identical GroupStatusView"
        );
    }

    #[test]
    fn group_status_small_n_suppression_prevents_individual_gift_inference() {
        let group = sample_group(&["alice", "bob"]);
        let mut users = HashMap::new();
        users.insert(UserId::new("alice"), make_test_user("alice", "Alice"));
        users.insert(UserId::new("bob"), make_test_user("bob", "Bob"));

        // Only 2 eligible wishes (< MIN_COORDINATION_AGGREGATE_WISHES = 3)
        let unclaimed = vec![
            make_present_for(
                "p-b1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(2500),
                None,
                false,
            ),
            make_present_for(
                "p-b2",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(3500),
                None,
                false,
            ),
        ];
        let mut claimed = unclaimed.clone();
        claimed[0].claimed_by = Some(UserId::new("alice"));
        claimed[0].purchased = true;

        let s_unclaimed =
            compute_group_status(&group, &UserId::new("alice"), &users, &unclaimed).unwrap();
        let s_claimed =
            compute_group_status(&group, &UserId::new("alice"), &users, &claimed).unwrap();

        assert_eq!(
            s_unclaimed.coordination.visibility,
            CoordinationVisibility::SuppressedSmallSample
        );
        assert_eq!(s_unclaimed.coordination.claimed_wish_count, None);
        assert_eq!(s_unclaimed.coordination.unclaimed_wish_count, None);
        assert_eq!(s_unclaimed.coordination.coverage_percent, None);
        assert!(
            !s_unclaimed
                .missing_actions
                .iter()
                .any(|a| a.kind == MissingActionKind::UnclaimedOthersWishes),
            "UnclaimedOthersWishes MUST NOT bypass small-N suppression"
        );
        assert_eq!(
            s_unclaimed, s_claimed,
            "When eligible_wish_count < 3, claimed vs unclaimed MUST produce identical GroupStatusView"
        );

        // Self-Claim Subtraction Attack guard: 3 eligible wishes where viewer claimed 1 ->
        // non-viewer pool (3 - 1 = 2 < 3) must remain SuppressedSmallSample.
        let three_with_self_claim = vec![
            make_present_for(
                "p1",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(1000),
                Some("alice"),
                false,
            ),
            make_present_for(
                "p2",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(2000),
                None,
                false,
            ),
            make_present_for(
                "p3",
                "grp-1",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(3000),
                None,
                false,
            ),
        ];
        let s_self_sub =
            compute_group_status(&group, &UserId::new("alice"), &users, &three_with_self_claim)
                .unwrap();
        assert_eq!(
            s_self_sub.coordination.visibility,
            CoordinationVisibility::SuppressedSmallSample
        );
        assert_eq!(s_self_sub.coordination.claimed_wish_count, None);
    }

    #[test]
    fn group_status_exact_partitions_and_all_missing_actions() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob", "carol"]);
        let sg_ready = SubgroupId::new("sg-ready");
        let sg_empty = SubgroupId::new("sg-empty");
        let sg_no_wishes = SubgroupId::new("sg-nowishes");

        for (id, name) in [
            (&sg_ready, "Alpha Family"),
            (&sg_empty, "Beta Family"),
            (&sg_no_wishes, "Gamma Family"),
        ] {
            group.subgroups.push(Subgroup {
                id: id.clone(),
                name: name.to_owned(),
                description: String::new(),
                avatar_id: None,
                created_by: UserId::new("alice"),
                created_at: now,
            });
        }
        group
            .member_subgroups
            .insert(UserId::new("alice"), sg_ready.clone());
        group
            .member_subgroups
            .insert(UserId::new("bob"), sg_no_wishes.clone());
        // carol is intentionally unassigned

        let child_with_wish = ManagedPersonId::new("mp-1");
        let child_without_wish = ManagedPersonId::new("mp-2");
        group.managed_persons.push(ManagedPerson {
            id: child_with_wish.clone(),
            name: "Leo".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: Some(sg_ready.clone()),
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.managed_persons.push(ManagedPerson {
            id: child_without_wish.clone(),
            name: "Maya".to_owned(),
            email: Some("maya.adult@example.com".to_owned()),
            notes: "Prefers books".to_owned(),
            subgroup_id: None,
            is_minor: false,
            parental_consent_attested: false,
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.pending_members.push(PendingMember {
            id: crate::domain::ids::PendingMemberId::new("pm-1"),
            email: "dave@example.com".to_owned(),
            name: "Dave".to_owned(),
            subgroup_id: Some(sg_ready.clone()),
            make_admin: false,
            avatar_id: None,
            added_by: UserId::new("alice"),
            created_at: now,
            last_invited_at: None,
            invite_sent_count: 0,
        });

        let mut users = HashMap::new();
        for (id, name) in [("alice", "Alice"), ("bob", "Bob"), ("carol", "Carol")] {
            users.insert(UserId::new(id), make_test_user(id, name));
        }

        // Legacy present without recipient_target + cross-group present (must be ignored)
        let mut legacy_carol = make_present_for(
            "p-carol-legacy",
            "grp-1",
            RecipientTarget::AccountUser(UserId::new("carol")),
            None,
            None,
            false,
        );
        legacy_carol.recipient_target = None;

        let presents = vec![
            // Alice has a shared subgroup wish (no price) — NOTE: Alice has 0 personal wishes!
            make_present_for(
                "p-sg-ready-shared",
                "grp-1",
                RecipientTarget::Subgroup(sg_ready.clone()),
                None,
                None,
                false,
            ),
            // Leo (managed person) has 2 wishes
            make_present_for(
                "p-leo-1",
                "grp-1",
                RecipientTarget::ManagedPerson(child_with_wish.clone()),
                Some(2000),
                Some("carol"),
                false,
            ),
            make_present_for(
                "p-leo-2",
                "grp-1",
                RecipientTarget::ManagedPerson(child_with_wish.clone()),
                Some(4000),
                None,
                false,
            ),
            // Carol (unassigned) has 1 unpriced legacy wish
            legacy_carol,
            // Foreign group present MUST be ignored
            make_present_for(
                "p-foreign",
                "grp-other",
                RecipientTarget::AccountUser(UserId::new("bob")),
                Some(99999),
                Some("alice"),
                true,
            ),
        ];

        let status = compute_group_status(&group, &UserId::new("alice"), &users, &presents).unwrap();

        // Partition conservation assertions
        let sg_members: usize = status.subgroups.iter().map(|s| s.member_count).sum();
        let sg_managed: usize = status.subgroups.iter().map(|s| s.managed_person_count).sum();
        let sg_pending: usize = status.subgroups.iter().map(|s| s.pending_member_count).sum();
        let sg_wishes: usize = status.subgroups.iter().map(|s| s.total_wish_count).sum();
        let sg_value: u64 = status
            .subgroups
            .iter()
            .map(|s| s.wishlist_total_value_cents)
            .sum();

        assert_eq!(sg_members + status.unassigned.member_count, status.totals.member_count);
        assert_eq!(
            sg_managed + status.unassigned.managed_person_count,
            status.totals.managed_person_count
        );
        assert_eq!(
            sg_pending + status.unassigned.pending_member_count,
            status.totals.pending_member_count
        );
        assert_eq!(
            sg_wishes + status.unassigned.total_wish_count,
            status.totals.total_wish_count
        );
        assert_eq!(
            sg_value + status.unassigned.wishlist_total_value_cents,
            status.totals.wishlist_total_value_cents
        );
        assert_eq!(
            status.coordination.eligible_wish_count + status.coordination.shielded_own_wish_count,
            status.totals.total_wish_count
        );
        assert_eq!(status.totals.total_wish_count, 4);
        assert_eq!(status.totals.wishlist_min_price_cents, Some(2000));
        assert_eq!(status.totals.wishlist_max_price_cents, Some(4000));
        assert_eq!(status.totals.wishlist_average_value_cents, Some(3000));

        // Verify exact non-overlapping missing actions triggered
        let kinds: Vec<MissingActionKind> =
            status.missing_actions.iter().map(|a| a.kind).collect();
        assert!(kinds.contains(&MissingActionKind::ViewerMissingWishes));
        assert!(!kinds.contains(&MissingActionKind::ViewerWishesMissingPrice));
        assert!(kinds.contains(&MissingActionKind::MembersMissingWishes));
        assert!(kinds.contains(&MissingActionKind::ManagedPersonsMissingWishes));
        assert!(kinds.contains(&MissingActionKind::PendingMembersWaiting));
        assert!(kinds.contains(&MissingActionKind::EmptySubgroups));
        assert!(kinds.contains(&MissingActionKind::SubgroupsMissingWishes));
        assert!(kinds.contains(&MissingActionKind::UnclaimedOthersWishes));
        assert!(kinds.contains(&MissingActionKind::UnassignedPeople));
        assert!(kinds.contains(&MissingActionKind::OthersWishesMissingPrice));

        // Adding a personal unpriced wish for Alice clears ViewerMissingWishes and triggers ViewerWishesMissingPrice
        let mut with_personal_unpriced = presents.clone();
        with_personal_unpriced.push(make_present_for(
            "p-alice-unpriced",
            "grp-1",
            RecipientTarget::AccountUser(UserId::new("alice")),
            None,
            None,
            false,
        ));
        let status_personal =
            compute_group_status(&group, &UserId::new("alice"), &users, &with_personal_unpriced)
                .unwrap();
        let personal_kinds: Vec<MissingActionKind> = status_personal
            .missing_actions
            .iter()
            .map(|a| a.kind)
            .collect();
        assert!(!personal_kinds.contains(&MissingActionKind::ViewerMissingWishes));
        assert!(personal_kinds.contains(&MissingActionKind::ViewerWishesMissingPrice));

        // COPPA is_minor projection verified
        let alpha_sg = status.subgroups.iter().find(|s| s.id == sg_ready).unwrap();
        assert!(alpha_sg.managed_persons[0].is_minor);
        assert!(!status.unassigned.managed_persons[0].is_minor);

        // EmptySubgroups (Beta) and SubgroupsMissingWishes (Gamma) must be disjoint
        let empty_action = status
            .missing_actions
            .iter()
            .find(|a| a.kind == MissingActionKind::EmptySubgroups)
            .unwrap();
        let no_wish_sg_action = status
            .missing_actions
            .iter()
            .find(|a| a.kind == MissingActionKind::SubgroupsMissingWishes)
            .unwrap();
        assert_eq!(empty_action.affected_targets.len(), 1);
        assert_eq!(empty_action.affected_targets[0].name, "Beta Family");
        assert_eq!(no_wish_sg_action.affected_targets.len(), 1);
        assert_eq!(no_wish_sg_action.affected_targets[0].name, "Gamma Family");

        // UnclaimedOthersWishes must NEVER populate affected_targets
        let unclaimed_action = status
            .missing_actions
            .iter()
            .find(|a| a.kind == MissingActionKind::UnclaimedOthersWishes)
            .unwrap();
        assert_eq!(unclaimed_action.count, 2);
        assert!(unclaimed_action.affected_targets.is_empty());
    }

    #[test]
    fn group_status_handles_dangling_deleted_subgroup_safely() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob"]);
        let deleted_sg = SubgroupId::new("sg-deleted");

        // Dangling references to a deleted subgroup across member, managed person, and present
        group
            .member_subgroups
            .insert(UserId::new("alice"), deleted_sg.clone());
        group.managed_persons.push(ManagedPerson {
            id: ManagedPersonId::new("mp-dangling"),
            name: "Leo".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: Some(deleted_sg.clone()),
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });

        let mut users = HashMap::new();
        users.insert(UserId::new("alice"), make_test_user("alice", "Alice"));
        users.insert(UserId::new("bob"), make_test_user("bob", "Bob"));

        let presents_unclaimed = vec![make_present_for(
            "p-dangling-sg",
            "grp-1",
            RecipientTarget::Subgroup(deleted_sg.clone()),
            Some(5000),
            None,
            false,
        )];
        let mut presents_bought = presents_unclaimed.clone();
        presents_bought[0].claimed_by = Some(UserId::new("bob"));
        presents_bought[0].purchased = true;

        let s1 =
            compute_group_status(&group, &UserId::new("alice"), &users, &presents_unclaimed)
                .unwrap();
        let s2 = compute_group_status(&group, &UserId::new("alice"), &users, &presents_bought)
            .unwrap();

        assert_eq!(s1, s2, "Dangling deleted subgroup wish must remain Surprise-Shielded");
        let mut cleaned_group = group.clone();
        cleaned_group.member_subgroups.clear();
        let s_cleaned = compute_group_status(
            &cleaned_group,
            &UserId::new("alice"),
            &users,
            &presents_bought,
        )
        .unwrap();
        assert_eq!(s_cleaned.coordination.eligible_wish_count, 0);
        assert_eq!(s_cleaned.coordination.shielded_own_wish_count, 1);

        assert_eq!(s1.subgroups.len(), 0);
        assert_eq!(s1.unassigned.member_count, 2);
        assert_eq!(s1.unassigned.managed_person_count, 1);
        assert_eq!(s1.unassigned.shared_wish_count, 1);
        assert_eq!(s1.unassigned.total_wish_count, s1.totals.total_wish_count);
        assert_eq!(
            s1.unassigned.wishlist_total_value_cents,
            s1.totals.wishlist_total_value_cents
        );
    }

    #[test]
    fn locale_normalization_and_accept_language_negotiation() {
        assert_eq!(normalize_locale(None), "en");
        assert_eq!(normalize_locale(Some("  ")), "en");
        assert_eq!(normalize_locale(Some("es-ES")), "es");
        assert_eq!(normalize_locale(Some("ca_ES")), "ca");
        assert_eq!(normalize_locale(Some("FR-ca")), "fr");
        assert_eq!(normalize_locale(Some("de-AT")), "de");
        assert_eq!(normalize_locale(Some("ar-SA")), "ar");
        assert_eq!(normalize_locale(Some("ja-JP")), "en");

        assert_eq!(parse_accept_language(None), "en");
        assert_eq!(
            parse_accept_language(Some("ja-JP, fr-FR;q=0.7, ca-ES;q=0.9")),
            "ca"
        );
        assert_eq!(
            parse_accept_language(Some("es;q=0, de-DE;q=0.8, en;q=0.5")),
            "de"
        );
        assert_eq!(parse_accept_language(Some("ar-EG,en;q=0.5")), "ar");
        assert_eq!(parse_accept_language(Some("*;q=0.8")), "en");
    }

    #[test]
    fn coppa_minor_validation_enforces_email_minimization_and_parental_attestation() {
        // Non-minor may have email without parental attestation
        assert!(validate_managed_person_coppa(false, Some("grandma@example.com"), false).is_ok());

        // Minor with email is rejected even if parental consent is attested
        assert!(validate_managed_person_coppa(true, Some("kid@example.com"), true).is_err());

        // Minor without parental attestation is rejected even with no email
        assert!(validate_managed_person_coppa(true, None, false).is_err());
        assert!(validate_managed_person_coppa(true, Some("   "), false).is_err());

        // Minor with parental attestation and no email is accepted
        assert!(validate_managed_person_coppa(true, None, true).is_ok());
        assert!(validate_managed_person_coppa(true, Some("   "), true).is_ok());
    }

    #[test]
    fn consent_gpc_override_and_erasure_confirmation() {
        assert_eq!(resolve_consent_update(true, true, false), (true, true, false));
        assert_eq!(
            resolve_consent_update(true, false, false),
            (true, false, false)
        );
        assert_eq!(
            resolve_consent_update(true, true, true),
            (false, false, true)
        );
        assert_eq!(
            resolve_consent_update(false, false, true),
            (false, false, true)
        );

        assert!(validate_account_erasure_confirmation("DELETE MY ACCOUNT").is_ok());
        assert!(validate_account_erasure_confirmation("delete my account").is_err());
        assert!(validate_account_erasure_confirmation("DELETE").is_err());
        assert!(validate_account_erasure_confirmation("").is_err());
    }

    #[test]
    fn apply_erase_user_from_group_transfers_creator_to_coadmin_and_scrubs_refs() {
        use crate::domain::ids::PendingMemberId;

        let now = Utc::now();
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let carol = UserId::new("carol");
        let sg_id = SubgroupId::new("sg-1");

        let mut group = sample_group(&["alice", "bob", "carol"]);
        // Carol is a co-admin; Bob is a regular member (even though Bob appears first in member_ids)
        group.admin_ids = vec![alice.clone(), carol.clone()];
        group.admin_reveal_own_claims.insert(alice.clone());
        group.member_subgroups.insert(alice.clone(), sg_id.clone());
        group
            .member_contact_emails
            .insert(alice.clone(), "alice@example.com".to_owned());
        group.subgroups.push(Subgroup {
            id: sg_id,
            name: "Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: alice.clone(),
            created_at: now,
        });
        group.managed_persons.push(ManagedPerson {
            id: ManagedPersonId::new("mp-1"),
            name: "Kid".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: None,
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: alice.clone(),
            created_at: now,
        });
        let alice_group_avatar = crate::domain::ids::AvatarId::new("avt_00000000000000000000000000000001");
        let alice_pending_avatar = crate::domain::ids::AvatarId::new("avt_00000000000000000000000000000002");
        let dave_pending_avatar = crate::domain::ids::AvatarId::new("avt_00000000000000000000000000000003");
        group
            .member_avatars
            .insert(alice.clone(), alice_group_avatar.clone());
        group.pending_members.push(PendingMember {
            id: PendingMemberId::new("pm-1"),
            email: "alice@example.com".to_owned(),
            name: "Alice Pending".to_owned(),
            subgroup_id: None,
            make_admin: false,
            avatar_id: Some(alice_pending_avatar.clone()),
            added_by: bob.clone(),
            created_at: now,
            last_invited_at: Some(now),
            invite_sent_count: 2,
        });
        group.pending_members.push(PendingMember {
            id: PendingMemberId::new("pm-2"),
            email: "dave@example.com".to_owned(),
            name: "Dave".to_owned(),
            subgroup_id: None,
            make_admin: false,
            avatar_id: Some(dave_pending_avatar.clone()),
            added_by: alice.clone(),
            created_at: now,
            last_invited_at: None,
            invite_sent_count: 0,
        });

        let outcome = apply_erase_user_from_group(&mut group, &alice, "ALICE@example.com");
        assert_eq!(
            outcome,
            GroupErasureOutcome::RetainedWithTransfer {
                new_creator: carol.clone(),
                removed_avatar_ids: vec![alice_group_avatar, alice_pending_avatar],
            }
        );
        assert!(!group.is_member(&alice));
        assert!(!group.admin_ids.contains(&alice));
        assert!(!group.admin_reveal_own_claims.contains(&alice));
        assert!(!group.member_subgroups.contains_key(&alice));
        assert!(!group.member_contact_emails.contains_key(&alice));
        assert!(!group.member_avatars.contains_key(&alice));
        assert_eq!(group.created_by, carol);
        assert!(group.is_creator(&carol));
        assert!(group.is_admin(&carol));
        assert_eq!(group.subgroups[0].created_by, carol);
        assert_eq!(group.managed_persons[0].created_by, carol);
        assert_eq!(group.pending_members.len(), 1);
        assert_eq!(group.pending_members[0].email, "dave@example.com");
        assert_eq!(group.pending_members[0].added_by, carol);
        assert_eq!(group.pending_members[0].avatar_id, Some(dave_pending_avatar));

        // Solo-member group returns DeletedEmptyGroup
        let mut solo = sample_group(&["alice"]);
        assert_eq!(
            apply_erase_user_from_group(&mut solo, &alice, "alice@example.com"),
            GroupErasureOutcome::DeletedEmptyGroup
        );
        assert!(solo.member_ids.is_empty());
    }

    #[test]
    fn pending_member_legacy_json_deserializes_with_default_invite_tracking() {
        let legacy_json = r#"{
            "id": "pm-legacy",
            "email": "legacy@example.com",
            "name": "Legacy Invitee",
            "added_by": "u-alice",
            "created_at": "2026-01-01T00:00:00Z"
        }"#;
        let parsed: PendingMember =
            serde_json::from_str(legacy_json).expect("legacy PendingMember must deserialize");
        assert_eq!(parsed.last_invited_at, None);
        assert_eq!(parsed.invite_sent_count, 0);
        assert_eq!(parsed.avatar_id, None);
        assert!(!parsed.make_admin);
    }

    #[test]
    fn pending_invite_resend_cooldown_boundaries_and_clock_skew() {
        use crate::domain::ids::PendingMemberId;
        use chrono::Duration;

        let base = Utc::now();
        let mut pm = PendingMember {
            id: PendingMemberId::new("pm-1"),
            email: "dave@example.com".to_owned(),
            name: "Dave".to_owned(),
            subgroup_id: None,
            make_admin: false,
            avatar_id: None,
            added_by: UserId::new("alice"),
            created_at: base,
            last_invited_at: None,
            invite_sent_count: 0,
        };

        // Never invited yet -> allowed immediately
        assert!(ensure_pending_invite_resend_cooldown(&pm, base).is_ok());

        // Sent at base -> blocked at +0s (60 seconds), +59.5s (1 second, never 0)
        pm.last_invited_at = Some(base);
        let err_zero = ensure_pending_invite_resend_cooldown(&pm, base).unwrap_err();
        match err_zero {
            DomainError::RateLimited(msg) => assert!(msg.contains("60 seconds"), "got: {msg}"),
            other => panic!("expected RateLimited, got {other:?}"),
        }

        let err_subsec =
            ensure_pending_invite_resend_cooldown(&pm, base + Duration::milliseconds(59_500))
                .unwrap_err();
        match err_subsec {
            DomainError::RateLimited(msg) => assert!(msg.contains("1 second "), "got: {msg}"),
            other => panic!("expected RateLimited, got {other:?}"),
        }

        // Backward NTP clock skew is clamped to max cooldown seconds (60s)
        let err_skew =
            ensure_pending_invite_resend_cooldown(&pm, base - Duration::seconds(120)).unwrap_err();
        match err_skew {
            DomainError::RateLimited(msg) => assert!(msg.contains("60 seconds"), "got: {msg}"),
            other => panic!("expected RateLimited, got {other:?}"),
        }

        // Exact boundary (60s) -> allowed
        assert!(
            ensure_pending_invite_resend_cooldown(
                &pm,
                base + Duration::seconds(PENDING_INVITE_RESEND_COOLDOWN_SECONDS)
            )
            .is_ok()
        );
    }

    #[test]
    fn validate_optional_note_strips_control_chars_bidi_and_normalizes_crlf() {
        let cleaned = validate_optional_note(Some("  Hello\r\nWorld\0!\x07\u{202E}spoof\u{2066}  "))
            .unwrap()
            .unwrap();
        assert_eq!(cleaned, "Hello\nWorld!spoof");
        assert_eq!(validate_optional_note(Some("\0\x01\u{202E}\r\n   ")).unwrap(), None);
        let huge = "a".repeat(MAX_MAIL_NOTE_LEN * 20);
        assert!(matches!(
            validate_optional_note(Some(&huge)),
            Err(DomainError::ValidationError(_))
        ));
    }

    #[test]
    fn sanitize_header_text_and_circle_invite_email_strip_unicode_bidi_controls() {
        let header = sanitize_header_text("Alice\u{202E}Spoof\u{2066}\r\nBcc: evil", 120);
        assert_eq!(header, "AliceSpoof Bcc: evil");
        assert!(!header.contains('\u{202E}'));
        assert!(!header.contains('\u{2066}'));

        let clean_note = validate_optional_note(Some("Join\u{202E}soon")).unwrap();
        let rendered = crate::domain::mail_templates::render_circle_invite_email(
            "Alice\u{202E}Admin",
            "Winter\u{2066}Circle",
            "Fun\u{202E}desc",
            "GIFT-ABCD-1234",
            "https://gifts.example.com",
            Some("Dave\u{202E}Guest\u{2069}"),
            clean_note.as_deref(),
        );
        for text in [&rendered.subject, &rendered.html, &rendered.text] {
            assert!(!text.contains('\u{202E}'), "RLO leaked: {text}");
            assert!(!text.contains('\u{2066}'), "LRI leaked: {text}");
            assert!(!text.contains('\u{2069}'), "PDI leaked: {text}");
        }
        assert!(rendered.subject.contains("AliceAdmin"));
        assert!(rendered.subject.contains("WinterCircle"));
        assert!(rendered.text.contains("Hi DaveGuest,"));
    }

    #[test]
    fn build_group_detail_view_minimizes_pending_invite_metadata_for_non_admins() {
        use crate::domain::ids::PendingMemberId;

        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob"]);
        group.pending_members.push(PendingMember {
            id: PendingMemberId::new("pm-1"),
            email: "dave@example.com".to_owned(),
            name: "Dave".to_owned(),
            subgroup_id: None,
            make_admin: false,
            avatar_id: None,
            added_by: UserId::new("alice"),
            created_at: now,
            last_invited_at: Some(now),
            invite_sent_count: 3,
        });
        let users = vec![
            make_test_user("alice", "Alice"),
            make_test_user("bob", "Bob"),
        ];

        let admin_view =
            build_group_detail_view(&group, &UserId::new("alice"), &users, "Alice".to_owned());
        assert_eq!(admin_view.pending_members[0].last_invited_at, Some(now));
        assert_eq!(admin_view.pending_members[0].invite_sent_count, 3);

        let member_view =
            build_group_detail_view(&group, &UserId::new("bob"), &users, "Alice".to_owned());
        assert_eq!(member_view.pending_members[0].last_invited_at, None);
        assert_eq!(member_view.pending_members[0].invite_sent_count, 0);
    }

    #[test]
    fn validate_present_target_enforces_role_and_membership_rules() {
        let mut group = sample_group(&["alice", "bob"]);
        let sg_id = SubgroupId::new("sg_home");
        let mp_id = ManagedPersonId::new("mp_leo");
        group.subgroups.push(Subgroup {
            id: sg_id.clone(),
            name: "Home".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: Utc::now(),
        });
        group.managed_persons.push(ManagedPerson {
            id: mp_id.clone(),
            name: "Leo".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: Some(sg_id.clone()),
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: Utc::now(),
        });

        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let outsider = UserId::new("outsider");

        assert!(validate_present_target_for_add(
            &RecipientTarget::AccountUser(bob.clone()),
            &bob,
            &group
        )
        .is_ok());
        assert!(validate_present_target_for_add(
            &RecipientTarget::AccountUser(bob.clone()),
            &alice,
            &group
        )
        .is_ok());
        assert_eq!(
            validate_present_target_for_add(
                &RecipientTarget::AccountUser(alice.clone()),
                &bob,
                &group
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_present_target_for_add(
                &RecipientTarget::AccountUser(outsider.clone()),
                &bob,
                &group
            ),
            Err(DomainError::Forbidden)
        );
        assert_eq!(
            validate_present_target_for_add(
                &RecipientTarget::AccountUser(outsider),
                &alice,
                &group
            ),
            Err(DomainError::NotFound)
        );
        assert!(validate_present_target_for_add(
            &RecipientTarget::ManagedPerson(mp_id),
            &bob,
            &group
        )
        .is_ok());
        assert_eq!(
            validate_present_target_for_add(
                &RecipientTarget::ManagedPerson(ManagedPersonId::new("mp_missing")),
                &bob,
                &group
            ),
            Err(DomainError::NotFound)
        );
        assert!(validate_present_target_for_add(
            &RecipientTarget::Subgroup(sg_id),
            &bob,
            &group
        )
        .is_ok());
        assert_eq!(
            validate_present_target_for_add(
                &RecipientTarget::Subgroup(SubgroupId::new("sg_missing")),
                &bob,
                &group
            ),
            Err(DomainError::NotFound)
        );
    }

    #[test]
    fn edit_target_validation_checks_source_before_destination() {
        let group = sample_group(&["alice", "bob"]);
        let bob = UserId::new("bob");
        let mut wish = sample_present("alice");
        let missing = RecipientTarget::ManagedPerson(ManagedPersonId::new("missing"));
        for target in [
            wish.effective_target(),
            RecipientTarget::AccountUser(bob.clone()),
            missing.clone(),
        ] {
            assert_eq!(
                validate_present_target_for_edit(&wish, &target, &bob, &group),
                Err(DomainError::Forbidden)
            );
        }
        wish.group_id = GroupId::new("elsewhere");
        assert_eq!(
            validate_present_target_for_edit(&wish, &missing, &bob, &group),
            Err(DomainError::NotFound)
        );
        assert_eq!(
            validate_present_target_for_edit(&wish, &missing, &UserId::new("outsider"), &group),
            Err(DomainError::NotGroupMember)
        );
    }

    #[test]
    fn apply_edit_present_conserves_claim_when_target_unchanged_and_resets_when_changed() {
        let now = Utc::now();
        let mut group = sample_group(&["alice", "bob", "carol"]);
        let mp_leo = ManagedPersonId::new("mp_leo");
        let sg_other = SubgroupId::new("sg_other");
        group.managed_persons.push(ManagedPerson {
            id: mp_leo.clone(),
            name: "Leo".to_owned(),
            email: None,
            notes: String::new(),
            subgroup_id: None,
            is_minor: true,
            parental_consent_attested: true,
            avatar_id: None,
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.subgroups.push(Subgroup {
            id: sg_other.clone(),
            name: "Other Family".to_owned(),
            description: String::new(),
            avatar_id: None,
            created_by: UserId::new("carol"),
            created_at: now,
        });

        // Legacy present (`recipient_target: None`, `created_by: None`) claimed & purchased by Bob
        let mut present = sample_present("alice");
        present.claimed_by = Some(UserId::new("bob"));
        present.claimed_at = Some(now);
        present.purchased = true;
        present.created_by = None;

        let input = validate_present_input(
            "Updated Wish",
            "Updated notes",
            "https://example.com/updated",
            None,
            Some(4200),
        )
        .unwrap();

        // Omitted target preserves claim & purchase
        apply_edit_present(&mut present, &UserId::new("alice"), &group, input.clone(), None, now)
            .unwrap();
        assert_eq!(present.claimed_by, Some(UserId::new("bob")));
        assert!(present.purchased);

        // Identical explicit target preserves claim & purchase (even for legacy recipient_target: None)
        apply_edit_present(
            &mut present,
            &UserId::new("alice"),
            &group,
            input.clone(),
            Some(RecipientTarget::AccountUser(UserId::new("alice"))),
            now,
        )
        .unwrap();
        assert_eq!(present.claimed_by, Some(UserId::new("bob")));
        assert!(present.purchased);

        // Changing target to ManagedPerson unconditionally resets claim & backfills legacy created_by
        apply_edit_present(
            &mut present,
            &UserId::new("alice"),
            &group,
            input.clone(),
            Some(RecipientTarget::ManagedPerson(mp_leo.clone())),
            now,
        )
        .unwrap();
        assert_eq!(present.effective_target(), RecipientTarget::ManagedPerson(mp_leo));
        assert_eq!(present.created_by, Some(UserId::new("alice")));
        assert_eq!(present.claimed_by, None);
        assert_eq!(present.claimed_at, None);
        assert!(!present.purchased);

        // Unauthorized manager (carol) on alice's wish gets Forbidden even with missing target
        let mut alice_wish = sample_present("alice");
        assert_eq!(
            apply_edit_present(
                &mut alice_wish,
                &UserId::new("carol"),
                &group,
                input,
                Some(RecipientTarget::Subgroup(SubgroupId::new("sg_nonexistent"))),
                now,
            ),
            Err(DomainError::Forbidden)
        );
    }
}
