use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::entities::{
    BudgetPlan, BudgetStatus, ConsentRecord, Group, ManagedPerson, Present, RecipientTarget,
    Subgroup, ValidatedPresentInput,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{SubgroupId, UserId};
use crate::domain::views::{
    BudgetBucketView, BudgetSummaryView, BuyingPresentView, GroupPresentView, ManagedPersonView,
    RecipientPresentView, SubgroupView, UnassignedSpendView,
};

const MAX_NAME_LEN: usize = 200;
const MAX_DESCRIPTION_LEN: usize = 2000;
const MAX_URL_LEN: usize = 2048;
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
pub const MAX_NOTES_LEN: usize = 300;

/// Current privacy & cookie policy version identifier.
pub const POLICY_VERSION: &str = "2026-12-01";

/// Maximum validity window for cookie/privacy consent records (180 days / CNIL 6-month guideline).
pub const CONSENT_TTL_DAYS: i64 = 180;

/// Supported BCP 47 primary language tags for UI & compliance metadata.
pub const SUPPORTED_LOCALES: &[&str] = &["en", "es", "ca", "fr", "de", "ar"];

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

/// CRITICAL GENERALIZED RECIPIENT PREDICATE.
///
/// Determines whether `actor` is a recipient of `present` within `group`:
/// - `AccountUser(uid)` -> `uid == actor`
/// - `ManagedPerson(_)` -> `false` (children / non-login people never log in)
/// - `Subgroup(sg_id)`  -> `actor` is assigned to `sg_id` in `group.member_subgroups`
pub fn is_present_recipient(present: &Present, actor: &UserId, group: &Group) -> bool {
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => &uid == actor,
        RecipientTarget::ManagedPerson(_) => false,
        RecipientTarget::Subgroup(sg_id) => group.member_subgroups.get(actor) == Some(&sg_id),
    }
}

/// Determines whether `actor` is allowed to edit or delete `present` within `group`.
///
/// - `AccountUser(uid)` -> only `uid == actor`
/// - `ManagedPerson(_)` -> any member of `group` (so parents/family can manage children's lists)
/// - `Subgroup(sg_id)`  -> members of `sg_id` OR the member who created the shared wish
pub fn can_manage_present(present: &Present, actor: &UserId, group: &Group) -> bool {
    if !group.is_member(actor) {
        return false;
    }
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => &uid == actor,
        RecipientTarget::ManagedPerson(_) => true,
        RecipientTarget::Subgroup(sg_id) => {
            group.member_subgroups.get(actor) == Some(&sg_id)
                || present.created_by.as_ref() == Some(actor)
        }
    }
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
/// `claimed_by(p) == Some(u) => !is_present_recipient(p, u, group)`.
pub fn can_assign_member_to_subgroup(
    user_id: &UserId,
    target_subgroup: Option<&SubgroupId>,
    presents: &[Present],
) -> Result<(), DomainError> {
    let Some(sg_id) = target_subgroup else {
        return Ok(());
    };

    let has_conflicting_claim = presents.iter().any(|p| {
        p.claimed_by.as_ref() == Some(user_id)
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
        if present.claimed_by.as_ref() != Some(actor) {
            continue;
        }
        if is_present_recipient(present, actor, group) {
            continue;
        }

        let bucket = match present_subgroup_bucket(present, group) {
            Some(sg_id) if group.find_subgroup(&sg_id).is_some() => {
                per_subgroup.entry(sg_id).or_default()
            }
            _ => &mut unassigned,
        };

        bucket.item_count += 1;
        match present.price_cents {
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
        member_user_ids,
        managed_person_ids,
        created_by: subgroup.created_by.clone(),
        created_at: subgroup.created_at,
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
        guardian_confirmed: person.guardian_confirmed,
        created_by: person.created_by.clone(),
        created_at: person.created_at,
    }
}

/// Projects a present strictly blindly (for its recipient or manager during add/edit),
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
        created_at: present.created_at,
        updated_at: present.updated_at,
    })
}

/// Projects a present for another member of the same group (strictly NOT a recipient).
pub fn project_for_group_member(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
    claimed_by_name: Option<String>,
) -> Result<GroupPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if is_present_recipient(present, viewer, group) {
        return Err(DomainError::SelfActionForbidden);
    }

    let target = present.effective_target();
    let subgroup_id = present_subgroup_bucket(present, group);
    let subgroup_name = subgroup_id
        .as_ref()
        .and_then(|sg_id| group.find_subgroup(sg_id))
        .map(|sg| sg.name.clone());
    let claimed_by_me = present.claimed_by.as_ref() == Some(viewer);

    Ok(GroupPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        recipient_name: target_name.clone(),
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
        claimed_by_name: if present.claimed_by.is_some() {
            claimed_by_name
        } else {
            None
        },
        claimed_by_me,
        purchased: present.purchased,
        created_at: present.created_at,
    })
}

/// Projects a present for its active claimer ("My Buying" list).
pub fn project_for_buyer(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    target_name: String,
    recipient_avatar_url: Option<String>,
) -> Result<BuyingPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if is_present_recipient(present, viewer, group) {
        return Err(DomainError::SelfActionForbidden);
    }
    if present.claimed_by.as_ref() != Some(viewer) {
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
        price_cents: present.price_cents,
        purchased: present.purchased,
        claimed_at,
    })
}

/// Pure domain transition: claim a present.
///
/// SECURITY / ORACLE-RESISTANCE INVARIANT:
/// Checks group membership and `is_present_recipient(present, actor, group) -> SelfActionForbidden`
/// BEFORE checking `present.claimed_by.is_some() -> AlreadyClaimed`.
/// Thus, ANY recipient (individual OR subgroup co-member) calling claim ALWAYS gets
/// `SelfActionForbidden` regardless of whether another member has claimed it.
pub fn apply_claim(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    now: DateTime<Utc>,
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
    if present.claimed_by.is_some() {
        return Err(DomainError::AlreadyClaimed);
    }

    present.claimed_by = Some(actor.clone());
    present.claimed_at = Some(now);
    present.purchased = false;
    Ok(())
}

/// Pure domain transition: unclaim a present.
///
/// SECURITY / ORACLE-RESISTANCE INVARIANT:
/// Checks `is_present_recipient(present, actor, group) -> SelfActionForbidden` BEFORE checking claimer.
/// Only the current claimer can unclaim, resetting `claimed_by`, `claimed_at`, and `purchased`.
pub fn apply_unclaim(
    present: &mut Present,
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
    if present.claimed_by.as_ref() != Some(actor) {
        return Err(DomainError::NotClaimer);
    }

    present.claimed_by = None;
    present.claimed_at = None;
    present.purchased = false;
    Ok(())
}

/// Pure domain transition: toggle purchased status on a claimed present.
///
/// SECURITY / ORACLE-RESISTANCE INVARIANT:
/// Checks `is_present_recipient(present, actor, group) -> SelfActionForbidden` BEFORE checking claimer.
/// Only the current claimer can update `purchased`.
pub fn apply_mark_purchased(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    purchased: bool,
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
    if present.claimed_by.as_ref() != Some(actor) {
        return Err(DomainError::NotClaimer);
    }

    present.purchased = purchased;
    Ok(())
}

/// Pure domain transition: edit a present's wishlist details (authorized manager only).
/// Preserves existing claim/purchase state untouched so buyers are not silently disrupted
/// and recipients NEVER observe claim state through editing.
pub fn apply_edit_present(
    present: &mut Present,
    actor: &UserId,
    group: &Group,
    input: ValidatedPresentInput,
    now: DateTime<Utc>,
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

/// Validates that a URL uses strictly `http://` or `https://` with a non-empty host.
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

    if parsed.host_str().is_none() {
        return Err(DomainError::ValidationError(format!(
            "{field_name} must include a valid host"
        )));
    }

    Ok(parsed)
}

/// Enforces COPPA / GDPR Art. 8 minor safeguards for non-login managed people:
/// 1. Parental/guardian confirmation is mandatory when `is_minor` is true.
/// 2. Email addresses MUST NOT be stored for minors (data minimization).
pub fn validate_managed_person_minor_rules(
    is_minor: bool,
    guardian_confirmed: bool,
    email: &Option<String>,
) -> Result<(), DomainError> {
    if is_minor && !guardian_confirmed {
        return Err(DomainError::ValidationError(
            "Parental or legal guardian confirmation is required for minors (GDPR Art. 8 / COPPA)"
                .to_owned(),
        ));
    }
    if is_minor && email.is_some() {
        return Err(DomainError::ValidationError(
            "Email addresses cannot be stored for minors (data minimization under GDPR Art. 8 / COPPA)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Pure result of resolving cookie/privacy consent flags under Global Privacy Control (`Sec-GPC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedConsent {
    pub essential: bool,
    pub preferences: bool,
    pub external_media: bool,
    pub gpc_honored: bool,
}

/// Resolves consent flags while honoring Global Privacy Control (`Sec-GPC: 1`):
/// - `essential` is ALWAYS `true`.
/// - When `gpc_active && !explicit_override`, forces `preferences = false`,
///   `external_media = false`, and `gpc_honored = true`.
pub fn resolve_consent(
    req_preferences: bool,
    req_external_media: bool,
    gpc_active: bool,
    explicit_override: bool,
) -> ResolvedConsent {
    if gpc_active && !explicit_override {
        ResolvedConsent {
            essential: true,
            preferences: false,
            external_media: false,
            gpc_honored: true,
        }
    } else {
        ResolvedConsent {
            essential: true,
            preferences: req_preferences,
            external_media: req_external_media,
            gpc_honored: gpc_active && !req_preferences && !req_external_media,
        }
    }
}

/// Validates whether a persisted or cookie-stored consent record is still current:
/// - `policy_version` MUST match the active `POLICY_VERSION`
/// - `recorded_at` MUST be strictly within `CONSENT_TTL_DAYS` (180 days) of `now`
pub fn is_consent_valid(record: &ConsentRecord, now: DateTime<Utc>) -> bool {
    record.policy_version == POLICY_VERSION
        && now < record.recorded_at + chrono::Duration::days(CONSENT_TTL_DAYS)
}

fn match_supported_locale(tag: &str) -> Option<&'static str> {
    let lower = tag.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if let Some(&exact) = SUPPORTED_LOCALES.iter().find(|&&l| l == lower) {
        return Some(exact);
    }
    let primary = lower.split(['-', '_']).next().unwrap_or("");
    SUPPORTED_LOCALES.iter().copied().find(|&l| l == primary)
}

/// Maps a raw locale tag (exact or primary subtag) to a supported locale, defaulting to `"en"`.
pub fn validate_locale(raw: &str) -> String {
    match_supported_locale(raw).unwrap_or("en").to_owned()
}

/// Negotiates the best supported locale from an HTTP `Accept-Language` header value,
/// respecting quality factors (`q=...`) and matching exact or primary subtags, defaulting to `"en"`.
pub fn negotiate_locale(accept_language: Option<&str>) -> &'static str {
    let Some(header) = accept_language.map(str::trim).filter(|s| !s.is_empty()) else {
        return "en";
    };

    let mut weighted: Vec<(f32, usize, &str)> = Vec::new();
    for (idx, part) in header.split(',').enumerate() {
        let mut segments = part.split(';');
        let tag = segments.next().map(str::trim).unwrap_or("");
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let mut q = 1.0_f32;
        for param in segments {
            let trimmed = param.trim();
            if let Some(val) = trimmed
                .strip_prefix("q=")
                .or_else(|| trimmed.strip_prefix("Q="))
                && let Ok(parsed) = val.trim().parse::<f32>()
                && parsed.is_finite()
            {
                q = parsed.clamp(0.0, 1.0);
            }
        }
        if q > 0.0 {
            weighted.push((q, idx, tag));
        }
    }

    weighted.sort_by(|a, b| {
        b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    });

    for (_, _, tag) in weighted {
        if let Some(locale) = match_supported_locale(tag) {
            return locale;
        }
    }

    "en"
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
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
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
                Some("Carol".to_owned())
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
                Some("Carol".to_owned())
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
            created_by: UserId::new("alice"),
            created_at: now,
        });
        group.subgroups.push(Subgroup {
            id: sg_b.clone(),
            name: "Beta Family".to_owned(),
            description: String::new(),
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
            guardian_confirmed: true,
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
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            created_at: Utc::now(),
        };

        assert!(ensure_group_member_limit(&full_group, &UserId::new("usr_0")).is_ok());
        assert!(matches!(
            ensure_group_member_limit(&full_group, &UserId::new("usr_overflow")),
            Err(DomainError::ValidationError(_))
        ));
    }

    #[test]
    fn managed_person_minor_rules_enforce_coppa_and_gdpr_art_8() {
        // Adult with email: allowed
        assert!(
            validate_managed_person_minor_rules(
                false,
                false,
                &Some("grandma@example.com".to_owned()),
            )
            .is_ok()
        );
        // Minor with guardian confirmation and no email: allowed
        assert!(validate_managed_person_minor_rules(true, true, &None).is_ok());

        // Minor without guardian confirmation: rejected
        let err_no_guardian = validate_managed_person_minor_rules(true, false, &None).unwrap_err();
        assert!(matches!(err_no_guardian, DomainError::ValidationError(_)));
        assert!(err_no_guardian.to_string().contains("guardian"));

        // Minor with email even if guardian confirmed: rejected
        let err_with_email = validate_managed_person_minor_rules(
            true,
            true,
            &Some("kid@example.com".to_owned()),
        )
        .unwrap_err();
        assert!(matches!(err_with_email, DomainError::ValidationError(_)));
        assert!(err_with_email.to_string().contains("Email"));
    }

    #[test]
    fn resolve_consent_always_sets_essential_and_honors_gpc() {
        // GPC active without explicit override -> forces optional categories off
        let gpc_forced = resolve_consent(true, true, true, false);
        assert_eq!(
            gpc_forced,
            ResolvedConsent {
                essential: true,
                preferences: false,
                external_media: false,
                gpc_honored: true,
            }
        );

        // GPC active WITH explicit user override -> respects user choice
        let gpc_overridden = resolve_consent(true, true, true, true);
        assert_eq!(
            gpc_overridden,
            ResolvedConsent {
                essential: true,
                preferences: true,
                external_media: true,
                gpc_honored: false,
            }
        );

        // GPC active WITH explicit user rejecting optional -> still honored
        let gpc_explicit_reject = resolve_consent(false, false, true, true);
        assert_eq!(
            gpc_explicit_reject,
            ResolvedConsent {
                essential: true,
                preferences: false,
                external_media: false,
                gpc_honored: true,
            }
        );

        // No GPC -> honors requested flags, essential always true
        let normal = resolve_consent(true, false, false, false);
        assert_eq!(
            normal,
            ResolvedConsent {
                essential: true,
                preferences: true,
                external_media: false,
                gpc_honored: false,
            }
        );
    }

    #[test]
    fn locale_validation_and_accept_language_negotiation() {
        assert_eq!(validate_locale("es"), "es");
        assert_eq!(validate_locale("ES-es"), "es");
        assert_eq!(validate_locale("ca_ES"), "ca");
        assert_eq!(validate_locale("ar-SA"), "ar");
        assert_eq!(validate_locale("zh-CN"), "en");
        assert_eq!(validate_locale(""), "en");

        assert_eq!(negotiate_locale(None), "en");
        assert_eq!(negotiate_locale(Some("")), "en");
        assert_eq!(negotiate_locale(Some("es-ES,es;q=0.9,en;q=0.8")), "es");
        assert_eq!(negotiate_locale(Some("pt-BR, ca-ES;q=0.8, en;q=0.5")), "ca");
        assert_eq!(negotiate_locale(Some("fr-CA;q=0.7, de-DE;q=0.9")), "de");
        assert_eq!(negotiate_locale(Some("de;q=0, fr;q=0.5")), "fr");
        assert_eq!(negotiate_locale(Some("ar-EG,en;q=0.8")), "ar");
        assert_eq!(negotiate_locale(Some("ja-JP,ko-KR;q=0.9")), "en");
    }

    #[test]
    fn consent_validity_enforces_180_day_ttl_and_policy_version() {
        let now = Utc::now();
        let fresh = ConsentRecord {
            user_id: Some(UserId::new("usr_alice")),
            policy_version: POLICY_VERSION.to_owned(),
            essential: true,
            preferences: true,
            external_media: false,
            gpc_honored: false,
            locale: "en".to_owned(),
            recorded_at: now - chrono::Duration::days(179),
        };
        assert!(is_consent_valid(&fresh, now));

        let expired_exact = ConsentRecord {
            recorded_at: now - chrono::Duration::days(CONSENT_TTL_DAYS),
            ..fresh.clone()
        };
        assert!(!is_consent_valid(&expired_exact, now));

        let expired_old = ConsentRecord {
            recorded_at: now - chrono::Duration::days(CONSENT_TTL_DAYS + 5),
            ..fresh.clone()
        };
        assert!(!is_consent_valid(&expired_old, now));

        let stale_policy = ConsentRecord {
            policy_version: "2025-01-01".to_owned(),
            ..fresh
        };
        assert!(!is_consent_valid(&stale_policy, now));
    }
}
