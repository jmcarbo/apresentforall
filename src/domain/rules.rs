use chrono::{DateTime, Utc};
use url::Url;

use crate::domain::entities::{Group, Present, ValidatedPresentInput};
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::views::{BuyingPresentView, GroupPresentView, RecipientPresentView};

const MAX_NAME_LEN: usize = 200;
const MAX_DESCRIPTION_LEN: usize = 2000;
const MAX_URL_LEN: usize = 2048;
const MAX_GROUP_NAME_LEN: usize = 100;
const MAX_GROUP_DESCRIPTION_LEN: usize = 500;

/// Small-disk anti-flood bounds to prevent unbounded file growth on compact persistent volumes.
pub const MAX_PRESENTS_PER_GROUP: usize = 500;
pub const MAX_GROUPS_PER_USER: usize = 50;
pub const MAX_MEMBERS_PER_GROUP: usize = 100;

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

/// Projects a present strictly for its recipient, stripping all claim and purchase state.
///
/// Guarantees non-interference: two `Present` values that differ only in
/// `claimed_by`, `claimed_at`, or `purchased` ALWAYS produce byte-for-byte identical
/// `RecipientPresentView` values.
pub fn project_for_recipient(
    present: &Present,
    viewer: &UserId,
) -> Result<RecipientPresentView, DomainError> {
    if viewer != &present.recipient_id {
        return Err(DomainError::Forbidden);
    }

    Ok(RecipientPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        created_at: present.created_at,
        updated_at: present.updated_at,
    })
}

/// Projects a present for another member of the same group (strictly NOT the recipient).
pub fn project_for_group_member(
    present: &Present,
    viewer: &UserId,
    group: &Group,
    recipient_name: String,
    claimed_by_name: Option<String>,
) -> Result<GroupPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if viewer == &present.recipient_id {
        return Err(DomainError::SelfActionForbidden);
    }

    let claimed_by_me = present.claimed_by.as_ref() == Some(viewer);

    Ok(GroupPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        recipient_name,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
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
    recipient_name: String,
    recipient_avatar_url: Option<String>,
) -> Result<BuyingPresentView, DomainError> {
    if !group.is_member(viewer) {
        return Err(DomainError::NotGroupMember);
    }
    if present.group_id != group.id {
        return Err(DomainError::NotFound);
    }
    if viewer == &present.recipient_id {
        return Err(DomainError::SelfActionForbidden);
    }
    if present.claimed_by.as_ref() != Some(viewer) {
        return Err(DomainError::NotClaimer);
    }
    let claimed_at = present.claimed_at.unwrap_or(present.updated_at);

    Ok(BuyingPresentView {
        id: present.id.clone(),
        group_id: present.group_id.clone(),
        recipient_id: present.recipient_id.clone(),
        recipient_name,
        recipient_avatar_url,
        name: present.name.clone(),
        description: present.description.clone(),
        url: present.url.clone(),
        image_url: present.image_url.clone(),
        purchased: present.purchased,
        claimed_at,
    })
}

/// Pure domain transition: claim a present.
///
/// SECURITY / ORACLE-RESISTANCE INVARIANT:
/// Checks group membership and `actor == present.recipient_id -> SelfActionForbidden`
/// BEFORE checking `present.claimed_by.is_some() -> AlreadyClaimed`.
/// Thus, a recipient calling claim ALWAYS gets `SelfActionForbidden` regardless of whether
/// another member has claimed it.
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
    if actor == &present.recipient_id {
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
/// Checks `actor == present.recipient_id -> SelfActionForbidden` BEFORE checking claimer.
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
    if actor == &present.recipient_id {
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
/// Checks `actor == present.recipient_id -> SelfActionForbidden` BEFORE checking claimer.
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
    if actor == &present.recipient_id {
        return Err(DomainError::SelfActionForbidden);
    }
    if present.claimed_by.as_ref() != Some(actor) {
        return Err(DomainError::NotClaimer);
    }

    present.purchased = purchased;
    Ok(())
}

/// Pure domain transition: edit a present's wishlist details (recipient only).
/// Preserves existing claim/purchase state untouched so buyers are not silently disrupted.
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
    if actor != &present.recipient_id {
        return Err(DomainError::Forbidden);
    }

    present.name = input.name;
    present.description = input.description;
    present.url = input.url;
    present.image_url = input.image_url;
    present.updated_at = now;
    Ok(())
}

/// Validates and normalizes a present's user-provided fields.
pub fn validate_present_input(
    name: &str,
    description: &str,
    url: &str,
    image_url: Option<&str>,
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

    Ok(ValidatedPresentInput {
        name: trimmed_name.to_owned(),
        description: trimmed_description.to_owned(),
        url: validated_url.into(),
        image_url: validated_image_url,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ids::{GroupId, InviteCode, PresentId};

    fn sample_group(members: &[&str]) -> Group {
        Group {
            id: GroupId::new("grp-1"),
            name: "Family".to_owned(),
            description: String::new(),
            invite_code: InviteCode::new("GIFT-AAAA-BBBB"),
            created_by: UserId::new("alice"),
            member_ids: members.iter().map(|m| UserId::new(*m)).collect(),
            created_at: Utc::now(),
        }
    }

    fn sample_present(recipient: &str) -> Present {
        let now = Utc::now();
        Present {
            id: PresentId::new("pres-1"),
            group_id: GroupId::new("grp-1"),
            recipient_id: UserId::new(recipient),
            name: "Espresso Machine".to_owned(),
            description: "Stainless steel dual boiler".to_owned(),
            url: "https://shop.example.com/espresso".to_owned(),
            image_url: Some("https://shop.example.com/espresso.jpg".to_owned()),
            claimed_by: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn recipient_projection_non_interference() {
        let alice = UserId::new("alice");
        let bob = UserId::new("bob");
        let now = Utc::now();

        let unclaimed = sample_present("alice");
        let mut claimed_and_purchased = unclaimed.clone();
        claimed_and_purchased.claimed_by = Some(bob);
        claimed_and_purchased.claimed_at = Some(now);
        claimed_and_purchased.purchased = true;

        let view1 = project_for_recipient(&unclaimed, &alice).unwrap();
        let view2 = project_for_recipient(&claimed_and_purchased, &alice).unwrap();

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

        // Case 1: Unclaimed present -> Alice attempts claim
        let mut p1 = sample_present("alice");
        let err_unclaimed = apply_claim(&mut p1, &alice, &group, now).unwrap_err();

        // Case 2: Claimed by Bob -> Alice attempts claim
        let mut p2 = sample_present("alice");
        apply_claim(&mut p2, &bob, &group, now).unwrap();
        let err_claimed = apply_claim(&mut p2, &alice, &group, now).unwrap_err();

        // Exact same error in both states -> zero oracle leakage!
        assert_eq!(err_unclaimed, DomainError::SelfActionForbidden);
        assert_eq!(err_claimed, DomainError::SelfActionForbidden);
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

        // Non-member cannot claim
        assert_eq!(
            apply_claim(&mut present, &outsider, &group, now).unwrap_err(),
            DomainError::NotGroupMember
        );

        // Bob claims
        apply_claim(&mut present, &bob, &group, now).unwrap();
        assert_eq!(present.claimed_by, Some(bob.clone()));
        assert!(!present.purchased);

        // Carol cannot double-claim
        assert_eq!(
            apply_claim(&mut present, &carol, &group, now).unwrap_err(),
            DomainError::AlreadyClaimed
        );

        // Carol cannot mark purchased or unclaim
        assert_eq!(
            apply_mark_purchased(&mut present, &carol, &group, true).unwrap_err(),
            DomainError::NotClaimer
        );
        assert_eq!(
            apply_unclaim(&mut present, &carol, &group).unwrap_err(),
            DomainError::NotClaimer
        );

        // Bob marks purchased
        apply_mark_purchased(&mut present, &bob, &group, true).unwrap();
        assert!(present.purchased);

        // Bob unclaims -> resets purchased too
        apply_unclaim(&mut present, &bob, &group).unwrap();
        assert_eq!(present.claimed_by, None);
        assert_eq!(present.claimed_at, None);
        assert!(!present.purchased);

        // Now Carol can claim
        apply_claim(&mut present, &carol, &group, now).unwrap();
        assert_eq!(present.claimed_by, Some(carol));
    }

    #[test]
    fn url_validation_rejects_dangerous_schemes() {
        assert!(validate_present_input("Book", "Nice", "https://example.com/book", None).is_ok());
        assert!(validate_present_input("Book", "Nice", "http://example.com/book", None).is_ok());

        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "not-a-url",
            "",
        ] {
            assert!(
                validate_present_input("Book", "Nice", bad, None).is_err(),
                "expected {bad} to be rejected"
            );
        }

        assert!(
            validate_present_input(
                "Book",
                "Nice",
                "https://example.com/book",
                Some("javascript:evil()")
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
            invite_code: InviteCode::new("GIFT-FULL-0001"),
            created_by: UserId::new("usr_0"),
            member_ids: full_members,
            created_at: Utc::now(),
        };

        // Existing member re-join remains allowed (idempotent)
        assert!(ensure_group_member_limit(&full_group, &UserId::new("usr_0")).is_ok());
        // New candidate beyond cap is rejected
        assert!(matches!(
            ensure_group_member_limit(&full_group, &UserId::new("usr_overflow")),
            Err(DomainError::ValidationError(_))
        ));
    }
}
