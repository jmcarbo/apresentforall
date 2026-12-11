use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::{
    Group, ManagedPerson, PendingMember, Present, RecipientTarget, Subgroup, User, default_currency,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, ManagedPersonId, PendingMemberId, PresentId, SubgroupId, UserId,
};
use crate::domain::rules::{
    MAX_GROUPS_PER_USER, MAX_MANAGED_PERSONS_PER_GROUP, MAX_MEMBERS_PER_GROUP,
    MAX_PENDING_MEMBERS_PER_GROUP, MAX_PRESENTS_PER_GROUP, MAX_SUBGROUPS_PER_GROUP,
    can_assign_member_to_subgroup, derive_display_name_from_email,
    ensure_assign_subgroup_oracle_safe, ensure_can_delete_group, ensure_group_admin,
    validate_currency, validate_delete_group_confirmation, validate_group_description,
    validate_group_name, validate_managed_person_coppa, validate_notes, validate_optional_email,
    validate_person_name, validate_present_input, validate_required_email, validate_subgroup_name,
};
use crate::domain::views::GroupDetailView;

pub const GROUP_EXPORT_FORMAT: &str = "apresentforall-group-export";
pub const GROUP_EXPORT_SCHEMA_VERSION: u32 = 1;
pub const MAX_REF_ID_LEN: usize = 64;

/// Maximum accepted HTTP request body size for group JSON imports (4 MiB).
/// Accommodates a maxed-out circle (500 presents + 100 members + 100 managed persons +
/// 50 subgroups + 50 pending invites) while defending small VMs against memory exhaustion.
pub const MAX_GROUP_IMPORT_BODY_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// Portable Export Document Schema (v1)
//
// HARD SURPRISE SHIELD & PRIVACY INVARIANTS:
// - Structurally OMITS `claimed_by`, `co_buyers`, `claimed_at`, `purchased`, `BudgetPlan`,
//   `admin_reveal_own_claims`, `invite_code`, `google_sub`, `Session`, `MailActivityRecord`,
//   `last_invited_at`, `invite_sent_count`, internal UUIDs, and all avatar IDs/URLs/blobs.
// - All deserialized structs use `#[serde(deny_unknown_fields)]` so injected or misspelled
//   fields (e.g. `claimed_by` or `minor` instead of `is_minor`) fail loudly with 400.
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupExportDocument {
    pub format: String,
    pub schema_version: u32,
    pub exported_at: DateTime<Utc>,
    pub group: ExportedGroupMeta,
    #[serde(default)]
    pub subgroups: Vec<ExportedSubgroup>,
    #[serde(default)]
    pub members: Vec<ExportedMember>,
    #[serde(default)]
    pub pending_members: Vec<ExportedPendingMember>,
    #[serde(default)]
    pub managed_persons: Vec<ExportedManagedPerson>,
    #[serde(default)]
    pub presents: Vec<ExportedPresent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedGroupMeta {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_currency")]
    pub currency: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedSubgroup {
    pub ref_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedMember {
    pub ref_id: String,
    pub email: String,
    pub name: String,
    #[serde(default)]
    pub contact_email: Option<String>,
    #[serde(default)]
    pub subgroup_ref: Option<String>,
    #[serde(default)]
    pub is_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedPendingMember {
    pub ref_id: String,
    pub email: String,
    pub name: String,
    #[serde(default)]
    pub subgroup_ref: Option<String>,
    #[serde(default)]
    pub make_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedManagedPerson {
    pub ref_id: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub subgroup_ref: Option<String>,
    #[serde(default)]
    pub is_minor: bool,
    #[serde(default)]
    pub parental_consent_attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportedRecipientRef {
    Member { ref_id: String },
    ManagedPerson { ref_id: String },
    Subgroup { ref_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedPresent {
    pub recipient: ExportedRecipientRef,
    pub name: String,
    pub description: String,
    pub url: String,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub price_cents: Option<u64>,
}

// ============================================================================
// Import Options, Warnings, Summary & Result Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStrategy {
    Merge,
    Wipe,
}

impl ImportStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Wipe => "wipe",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataUpdateMode {
    KeepExisting,
    UseExported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnregisteredMemberStrategy {
    #[default]
    PendingMember,
    ManagedPerson,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMetadataOverrides {
    pub name: Option<String>,
    pub description: Option<String>,
    pub currency: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningCode {
    UnregisteredMemberWishesSkipped,
    MemberImportedAsManagedPerson,
    SubgroupAssignmentSkippedSurpriseShield,
    SubgroupAssignmentSkippedClaimConflict,
    MemberSkippedGroupLimit,
    PendingMemberSkippedActiveMember,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportWarning {
    pub code: ImportWarningCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

/// Structural summary of an import operation.
///
/// PRIVACY INVARIANT: By construction, contains ZERO claim, buyer, purchase, or private-budget
/// counts so importing or wiping a circle NEVER reveals whether anyone claimed/bought any wish
/// or configured a private `BudgetPlan`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupImportSummary {
    pub target_mode: String,
    pub strategy: Option<String>,
    pub group_name: String,
    pub subgroups_created: usize,
    pub subgroups_matched: usize,
    pub members_added: usize,
    pub members_existing: usize,
    pub members_imported_as_pending: usize,
    pub members_imported_as_managed_persons: usize,
    pub pending_members_created: usize,
    pub pending_members_existing: usize,
    pub managed_persons_created: usize,
    pub managed_persons_matched: usize,
    pub presents_created: usize,
    pub presents_skipped_duplicate: usize,
    pub presents_skipped_unregistered: usize,
    pub wiped_presents: usize,
    pub wiped_subgroups: usize,
    pub wiped_managed_persons: usize,
    pub wiped_pending_members: usize,
    pub wiped_members_removed: usize,
    pub wiped_avatars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupImportResult {
    pub dry_run: bool,
    pub group: Option<GroupDetailView>,
    pub summary: GroupImportSummary,
    pub warnings: Vec<ImportWarning>,
}

/// Pure output of planning a `create_new`, `merge`, or `wipe` import in memory before disk writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedImport {
    pub group: Group,
    pub new_presents: Vec<Present>,
    pub summary: GroupImportSummary,
    pub warnings: Vec<ImportWarning>,
    pub displaced_pending_avatars: Vec<AvatarId>,
    pub old_group_avatars: Vec<AvatarId>,
}

// ============================================================================
// Internal Validated Document Types
// ============================================================================

#[derive(Debug, Clone)]
pub struct ValidatedExportDocument {
    pub group: ExportedGroupMeta,
    pub subgroups: Vec<ExportedSubgroup>,
    pub members: Vec<ExportedMember>,
    pub pending_members: Vec<ExportedPendingMember>,
    pub managed_persons: Vec<ExportedManagedPerson>,
    pub presents: Vec<ValidatedExportedPresent>,
}

#[derive(Debug, Clone)]
pub struct ValidatedExportedPresent {
    pub recipient: ExportedRecipientRef,
    pub name: String,
    pub description: String,
    pub url: String,
    pub image_url: Option<String>,
    pub price_cents: Option<u64>,
}

/// Callback table for allocating fresh domain IDs purely without coupling `domain` to `ports`.
pub struct ImportIdAllocator<'a> {
    pub next_subgroup_id: &'a (dyn Fn() -> SubgroupId + Sync),
    pub next_managed_person_id: &'a (dyn Fn() -> ManagedPersonId + Sync),
    pub next_pending_member_id: &'a (dyn Fn() -> PendingMemberId + Sync),
    pub next_present_id: &'a (dyn Fn() -> PresentId + Sync),
}

// ============================================================================
// Pure Filename Sanitization (Header-Injection Safe)
// ============================================================================

/// Converts an arbitrary group name into a strictly ASCII `[a-z0-9-]` slug (max 48 chars,
/// fallback `"group"`), safe for `Content-Disposition` headers across all browsers & OSes.
pub fn sanitize_export_filename_slug(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;

    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }

    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "group".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub fn build_export_filename(group_name: &str) -> String {
    format!(
        "apresentforall-{}-export.json",
        sanitize_export_filename_slug(group_name)
    )
}

// ============================================================================
// Pure Group Export Builder (Unconditional Surprise Shield Non-Interference)
// ============================================================================

/// Builds a portable, Surprise-Shield-safe `GroupExportDocument`.
///
/// SECURITY & PRIVACY INVARIANTS:
/// - Caller must be a group admin (`ensure_group_admin`).
/// - Unconditionally omits ALL claim/purchase/budget/override/invite/OAuth/avatar data,
///   even if `actor` has `admin_reveal_own_claims` enabled.
/// - Deterministic sorting for reproducible, diff-friendly exports.
pub fn build_group_export(
    group: &Group,
    actor: &UserId,
    member_users: &[User],
    presents: &[Present],
    now: DateTime<Utc>,
) -> Result<GroupExportDocument, DomainError> {
    ensure_group_admin(group, actor)?;

    // 1. Subgroups (sorted deterministically by lowercase name, then id)
    let mut sorted_subgroups: Vec<&Subgroup> = group.subgroups.iter().collect();
    sorted_subgroups.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let mut subgroup_ref_map: HashMap<SubgroupId, String> = HashMap::new();
    let mut exported_subgroups = Vec::with_capacity(sorted_subgroups.len());
    for (idx, sg) in sorted_subgroups.iter().enumerate() {
        let ref_id = format!("sg_{}", idx + 1);
        subgroup_ref_map.insert(sg.id.clone(), ref_id.clone());
        exported_subgroups.push(ExportedSubgroup {
            ref_id,
            name: sg.name.clone(),
            description: sg.description.clone(),
        });
    }

    // 2. Active signed-in members (sorted by lowercase email, then id)
    let users_by_id: HashMap<&UserId, &User> = member_users.iter().map(|u| (&u.id, u)).collect();
    let mut active_users: Vec<&User> = group
        .member_ids
        .iter()
        .filter_map(|uid| users_by_id.get(uid).copied())
        .collect();
    active_users.sort_by(|a, b| {
        a.email
            .to_ascii_lowercase()
            .cmp(&b.email.to_ascii_lowercase())
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
    active_users.dedup_by(|a, b| a.id == b.id);

    let mut member_ref_map: HashMap<UserId, String> = HashMap::new();
    let mut active_emails: BTreeSet<String> = BTreeSet::new();
    let mut exported_members = Vec::with_capacity(active_users.len());
    for (idx, user) in active_users.iter().enumerate() {
        let normalized_email = user.email.trim().to_ascii_lowercase();
        let ref_id = format!("mem_{}", idx + 1);
        member_ref_map.insert(user.id.clone(), ref_id.clone());
        active_emails.insert(normalized_email.clone());
        let subgroup_ref = group
            .member_subgroups
            .get(&user.id)
            .and_then(|sg_id| subgroup_ref_map.get(sg_id))
            .cloned();
        let contact_email = group
            .member_contact_emails
            .get(&user.id)
            .and_then(|raw| validate_optional_email(Some(raw)).ok().flatten());
        exported_members.push(ExportedMember {
            ref_id,
            email: normalized_email,
            name: user.name.clone(),
            contact_email,
            subgroup_ref,
            is_admin: group.is_admin(&user.id),
        });
    }

    // 3. Pending members (sorted by lowercase email, then id; exclude any stale entry duplicating active member)
    let mut sorted_pending: Vec<&PendingMember> = group
        .pending_members
        .iter()
        .filter(|pm| !active_emails.contains(&pm.email.trim().to_ascii_lowercase()))
        .collect();
    sorted_pending.sort_by(|a, b| {
        a.email
            .to_ascii_lowercase()
            .cmp(&b.email.to_ascii_lowercase())
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
    let mut seen_pending_emails: BTreeSet<String> = BTreeSet::new();
    let mut exported_pending = Vec::new();
    for pm in sorted_pending {
        let normalized_email = pm.email.trim().to_ascii_lowercase();
        if !seen_pending_emails.insert(normalized_email.clone()) {
            continue;
        }
        let ref_id = format!("pm_{}", exported_pending.len() + 1);
        let subgroup_ref = pm
            .subgroup_id
            .as_ref()
            .and_then(|sg_id| subgroup_ref_map.get(sg_id))
            .cloned();
        exported_pending.push(ExportedPendingMember {
            ref_id,
            email: normalized_email,
            name: pm.name.clone(),
            subgroup_ref,
            make_admin: pm.make_admin,
        });
    }

    // 4. Managed persons (non-login / children; sorted by lowercase name, then id)
    let mut sorted_managed: Vec<&ManagedPerson> = group.managed_persons.iter().collect();
    sorted_managed.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let mut managed_ref_map: HashMap<ManagedPersonId, String> = HashMap::new();
    let mut exported_managed = Vec::with_capacity(sorted_managed.len());
    for (idx, mp) in sorted_managed.iter().enumerate() {
        let ref_id = format!("mp_{}", idx + 1);
        managed_ref_map.insert(mp.id.clone(), ref_id.clone());
        let subgroup_ref = mp
            .subgroup_id
            .as_ref()
            .and_then(|sg_id| subgroup_ref_map.get(sg_id))
            .cloned();
        // Enforce COPPA data minimization defensively on export too
        let email = if mp.is_minor { None } else { mp.email.clone() };
        exported_managed.push(ExportedManagedPerson {
            ref_id,
            name: mp.name.clone(),
            email,
            notes: mp.notes.clone(),
            subgroup_ref,
            is_minor: mp.is_minor,
            parental_consent_attested: mp.is_minor && mp.parental_consent_attested,
        });
    }

    // 5. Presents (strictly blind: NEVER reads claimed_by, claimed_at, or purchased!)
    let mut exported_presents = Vec::new();
    for p in presents.iter().filter(|p| p.group_id == group.id) {
        let recipient = match p.effective_target() {
            RecipientTarget::AccountUser(uid) => match member_ref_map.get(&uid) {
                Some(ref_id) => ExportedRecipientRef::Member {
                    ref_id: ref_id.clone(),
                },
                None => continue,
            },
            RecipientTarget::ManagedPerson(mp_id) => match managed_ref_map.get(&mp_id) {
                Some(ref_id) => ExportedRecipientRef::ManagedPerson {
                    ref_id: ref_id.clone(),
                },
                None => continue,
            },
            RecipientTarget::Subgroup(sg_id) => match subgroup_ref_map.get(&sg_id) {
                Some(ref_id) => ExportedRecipientRef::Subgroup {
                    ref_id: ref_id.clone(),
                },
                None => continue,
            },
        };
        exported_presents.push(ExportedPresent {
            recipient,
            name: p.name.clone(),
            description: p.description.clone(),
            url: p.url.clone(),
            image_url: p.image_url.clone(),
            price_cents: p.price_cents,
        });
    }
    exported_presents.sort_by(|a, b| {
        let key_a = match &a.recipient {
            ExportedRecipientRef::Member { ref_id } => (0u8, ref_id.as_str()),
            ExportedRecipientRef::ManagedPerson { ref_id } => (1u8, ref_id.as_str()),
            ExportedRecipientRef::Subgroup { ref_id } => (2u8, ref_id.as_str()),
        };
        let key_b = match &b.recipient {
            ExportedRecipientRef::Member { ref_id } => (0u8, ref_id.as_str()),
            ExportedRecipientRef::ManagedPerson { ref_id } => (1u8, ref_id.as_str()),
            ExportedRecipientRef::Subgroup { ref_id } => (2u8, ref_id.as_str()),
        };
        key_a
            .cmp(&key_b)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.url.cmp(&b.url))
            .then_with(|| a.description.cmp(&b.description))
            .then_with(|| a.price_cents.cmp(&b.price_cents))
            .then_with(|| a.image_url.cmp(&b.image_url))
    });

    Ok(GroupExportDocument {
        format: GROUP_EXPORT_FORMAT.to_owned(),
        schema_version: GROUP_EXPORT_SCHEMA_VERSION,
        exported_at: now,
        group: ExportedGroupMeta {
            name: group.name.clone(),
            description: group.description.clone(),
            currency: group.currency.clone(),
        },
        subgroups: exported_subgroups,
        members: exported_members,
        pending_members: exported_pending,
        managed_persons: exported_managed,
        presents: exported_presents,
    })
}

// ============================================================================
// Pure Document Validation (All-or-Nothing Before Any Mutation)
// ============================================================================

fn validate_ref_id(raw: &str, field: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REF_ID_LEN {
        return Err(DomainError::ValidationError(format!(
            "{field} must be between 1 and {MAX_REF_ID_LEN} characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DomainError::ValidationError(format!(
            "{field} must contain only ASCII letters, digits, '_' or '-'"
        )));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_export_document(
    doc: &GroupExportDocument,
) -> Result<ValidatedExportDocument, DomainError> {
    if doc.format.trim() != GROUP_EXPORT_FORMAT {
        return Err(DomainError::ValidationError(format!(
            "unsupported export format: expected '{GROUP_EXPORT_FORMAT}'"
        )));
    }
    if doc.schema_version != GROUP_EXPORT_SCHEMA_VERSION {
        return Err(DomainError::ValidationError(format!(
            "unsupported export schema_version {}: expected {GROUP_EXPORT_SCHEMA_VERSION}",
            doc.schema_version
        )));
    }

    // Raw collection caps checked up front
    if doc.subgroups.len() > MAX_SUBGROUPS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "export contains too many subgroups (max {MAX_SUBGROUPS_PER_GROUP})"
        )));
    }
    if doc.members.len() > MAX_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "export contains too many members (max {MAX_MEMBERS_PER_GROUP})"
        )));
    }
    if doc.pending_members.len() > MAX_PENDING_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "export contains too many pending members (max {MAX_PENDING_MEMBERS_PER_GROUP})"
        )));
    }
    if doc.managed_persons.len() > MAX_MANAGED_PERSONS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "export contains too many non-login people (max {MAX_MANAGED_PERSONS_PER_GROUP})"
        )));
    }
    if doc.presents.len() > MAX_PRESENTS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "export contains too many presents (max {MAX_PRESENTS_PER_GROUP})"
        )));
    }

    let valid_group = ExportedGroupMeta {
        name: validate_group_name(&doc.group.name)?,
        description: validate_group_description(Some(&doc.group.description))?,
        currency: validate_currency(Some(&doc.group.currency))?,
    };

    // Subgroups
    let mut subgroup_refs: BTreeSet<String> = BTreeSet::new();
    let mut valid_subgroups = Vec::with_capacity(doc.subgroups.len());
    for (idx, sg) in doc.subgroups.iter().enumerate() {
        let ref_id = validate_ref_id(&sg.ref_id, &format!("subgroups[{idx}].ref_id"))?;
        if !subgroup_refs.insert(ref_id.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate subgroup ref_id '{ref_id}'"
            )));
        }
        valid_subgroups.push(ExportedSubgroup {
            ref_id,
            name: validate_subgroup_name(&sg.name)?,
            description: validate_group_description(Some(&sg.description))?,
        });
    }

    // Members
    let mut member_refs: BTreeSet<String> = BTreeSet::new();
    let mut seen_emails: BTreeSet<String> = BTreeSet::new();
    let mut valid_members = Vec::with_capacity(doc.members.len());
    for (idx, m) in doc.members.iter().enumerate() {
        let ref_id = validate_ref_id(&m.ref_id, &format!("members[{idx}].ref_id"))?;
        if !member_refs.insert(ref_id.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate member ref_id '{ref_id}'"
            )));
        }
        let email = validate_required_email(&m.email)?;
        if !seen_emails.insert(email.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate member email '{email}' in export file"
            )));
        }
        let name = if m.name.trim().is_empty() {
            derive_display_name_from_email(&email)
        } else {
            validate_person_name(&m.name)?
        };
        let contact_email = validate_optional_email(m.contact_email.as_deref())?;
        let subgroup_ref = match m.subgroup_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let valid_r = validate_ref_id(r, &format!("members[{idx}].subgroup_ref"))?;
                if !subgroup_refs.contains(&valid_r) {
                    return Err(DomainError::ValidationError(format!(
                        "members[{idx}].subgroup_ref '{valid_r}' does not exist in export subgroups"
                    )));
                }
                Some(valid_r)
            }
            None => None,
        };
        valid_members.push(ExportedMember {
            ref_id,
            email,
            name,
            contact_email,
            subgroup_ref,
            is_admin: m.is_admin,
        });
    }

    // Pending members
    let mut pending_refs: BTreeSet<String> = BTreeSet::new();
    let mut valid_pending = Vec::with_capacity(doc.pending_members.len());
    for (idx, pm) in doc.pending_members.iter().enumerate() {
        let ref_id = validate_ref_id(&pm.ref_id, &format!("pending_members[{idx}].ref_id"))?;
        if !pending_refs.insert(ref_id.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate pending_member ref_id '{ref_id}'"
            )));
        }
        let email = validate_required_email(&pm.email)?;
        if !seen_emails.insert(email.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate email '{email}' across members/pending_members in export file"
            )));
        }
        let name = if pm.name.trim().is_empty() {
            derive_display_name_from_email(&email)
        } else {
            validate_person_name(&pm.name)?
        };
        let subgroup_ref = match pm.subgroup_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let valid_r = validate_ref_id(r, &format!("pending_members[{idx}].subgroup_ref"))?;
                if !subgroup_refs.contains(&valid_r) {
                    return Err(DomainError::ValidationError(format!(
                        "pending_members[{idx}].subgroup_ref '{valid_r}' does not exist in export subgroups"
                    )));
                }
                Some(valid_r)
            }
            None => None,
        };
        valid_pending.push(ExportedPendingMember {
            ref_id,
            email,
            name,
            subgroup_ref,
            make_admin: pm.make_admin,
        });
    }

    // Managed persons (enforcing GDPR Art. 8 / COPPA!)
    let mut managed_refs: BTreeSet<String> = BTreeSet::new();
    let mut valid_managed = Vec::with_capacity(doc.managed_persons.len());
    for (idx, mp) in doc.managed_persons.iter().enumerate() {
        let ref_id = validate_ref_id(&mp.ref_id, &format!("managed_persons[{idx}].ref_id"))?;
        if !managed_refs.insert(ref_id.clone()) {
            return Err(DomainError::ValidationError(format!(
                "duplicate managed_person ref_id '{ref_id}'"
            )));
        }
        let name = validate_person_name(&mp.name)?;
        let email = validate_optional_email(mp.email.as_deref())?;
        validate_managed_person_coppa(mp.is_minor, email.as_deref(), mp.parental_consent_attested)?;
        let notes = validate_notes(Some(&mp.notes))?;
        let subgroup_ref = match mp.subgroup_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                let valid_r = validate_ref_id(r, &format!("managed_persons[{idx}].subgroup_ref"))?;
                if !subgroup_refs.contains(&valid_r) {
                    return Err(DomainError::ValidationError(format!(
                        "managed_persons[{idx}].subgroup_ref '{valid_r}' does not exist in export subgroups"
                    )));
                }
                Some(valid_r)
            }
            None => None,
        };
        valid_managed.push(ExportedManagedPerson {
            ref_id,
            name,
            email,
            notes,
            subgroup_ref,
            is_minor: mp.is_minor,
            parental_consent_attested: mp.is_minor && mp.parental_consent_attested,
        });
    }

    // Presents
    let mut valid_presents = Vec::with_capacity(doc.presents.len());
    for (idx, p) in doc.presents.iter().enumerate() {
        let recipient = match &p.recipient {
            ExportedRecipientRef::Member { ref_id } => {
                let r = validate_ref_id(ref_id, &format!("presents[{idx}].recipient.ref_id"))?;
                if !member_refs.contains(&r) {
                    return Err(DomainError::ValidationError(format!(
                        "presents[{idx}] references unknown member ref_id '{r}'"
                    )));
                }
                ExportedRecipientRef::Member { ref_id: r }
            }
            ExportedRecipientRef::ManagedPerson { ref_id } => {
                let r = validate_ref_id(ref_id, &format!("presents[{idx}].recipient.ref_id"))?;
                if !managed_refs.contains(&r) {
                    return Err(DomainError::ValidationError(format!(
                        "presents[{idx}] references unknown managed_person ref_id '{r}'"
                    )));
                }
                ExportedRecipientRef::ManagedPerson { ref_id: r }
            }
            ExportedRecipientRef::Subgroup { ref_id } => {
                let r = validate_ref_id(ref_id, &format!("presents[{idx}].recipient.ref_id"))?;
                if !subgroup_refs.contains(&r) {
                    return Err(DomainError::ValidationError(format!(
                        "presents[{idx}] references unknown subgroup ref_id '{r}'"
                    )));
                }
                ExportedRecipientRef::Subgroup { ref_id: r }
            }
        };

        let validated = validate_present_input(
            &p.name,
            &p.description,
            &p.url,
            p.image_url.as_deref(),
            p.price_cents,
        )?;
        valid_presents.push(ValidatedExportedPresent {
            recipient,
            name: validated.name,
            description: validated.description,
            url: validated.url,
            image_url: validated.image_url,
            price_cents: validated.price_cents,
        });
    }

    Ok(ValidatedExportDocument {
        group: valid_group,
        subgroups: valid_subgroups,
        members: valid_members,
        pending_members: valid_pending,
        managed_persons: valid_managed,
        presents: valid_presents,
    })
}

// ============================================================================
// Metadata Resolution Helper
// ============================================================================

fn resolve_group_metadata(
    existing: Option<&Group>,
    exported: &ExportedGroupMeta,
    metadata_mode: MetadataUpdateMode,
    overrides: &GroupMetadataOverrides,
) -> Result<(String, String, String), DomainError> {
    let base_name = match (existing, metadata_mode) {
        (Some(g), MetadataUpdateMode::KeepExisting) => g.name.as_str(),
        _ => exported.name.as_str(),
    };
    let base_desc = match (existing, metadata_mode) {
        (Some(g), MetadataUpdateMode::KeepExisting) => g.description.as_str(),
        _ => exported.description.as_str(),
    };
    let base_currency = match (existing, metadata_mode) {
        (Some(g), MetadataUpdateMode::KeepExisting) => g.currency.as_str(),
        _ => exported.currency.as_str(),
    };

    let final_name = match overrides.name.as_deref() {
        Some(raw) => validate_group_name(raw)?,
        None => validate_group_name(base_name)?,
    };
    let final_desc = match overrides.description.as_deref() {
        Some(raw) => validate_group_description(Some(raw))?,
        None => validate_group_description(Some(base_desc))?,
    };
    let final_currency = match overrides.currency.as_deref() {
        Some(raw) => validate_currency(Some(raw))?,
        None => validate_currency(Some(base_currency))?,
    };

    Ok((final_name, final_desc, final_currency))
}

// ============================================================================
// Pure Import Planners (CreateNew, Merge, Wipe)
// ============================================================================

enum ResolvedMemberTarget {
    AccountUser(UserId),
    ManagedPerson(ManagedPersonId),
    UnresolvedPending { email: String },
    SkippedGroupLimit { email: String },
}

fn check_final_group_caps(group: &Group, total_presents: usize) -> Result<(), DomainError> {
    if group.member_ids.len() > MAX_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "import would exceed the maximum of {MAX_MEMBERS_PER_GROUP} members in this group"
        )));
    }
    if group.subgroups.len() > MAX_SUBGROUPS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "import would exceed the maximum of {MAX_SUBGROUPS_PER_GROUP} subgroups in this group"
        )));
    }
    if group.managed_persons.len() > MAX_MANAGED_PERSONS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "import would exceed the maximum of {MAX_MANAGED_PERSONS_PER_GROUP} non-login people in this group"
        )));
    }
    if group.pending_members.len() > MAX_PENDING_MEMBERS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "import would exceed the maximum of {MAX_PENDING_MEMBERS_PER_GROUP} pending member invitations in this group"
        )));
    }
    if total_presents > MAX_PRESENTS_PER_GROUP {
        return Err(DomainError::ValidationError(format!(
            "import would exceed the maximum of {MAX_PRESENTS_PER_GROUP} presents in this group"
        )));
    }
    Ok(())
}

/// Plans creating a brand-new group from a validated export document.
///
/// `allowed_users_by_email` MUST contain only `actor` and `actor`'s established co-members
/// (preventing cross-user email enumeration and forced enrollment of strangers).
#[allow(clippy::too_many_arguments)]
pub fn plan_create_new_import(
    actor: &User,
    new_group_id: GroupId,
    invite_code: InviteCode,
    doc: &ValidatedExportDocument,
    overrides: &GroupMetadataOverrides,
    unregistered_strategy: UnregisteredMemberStrategy,
    allowed_users_by_email: &HashMap<String, User>,
    user_group_counts: &HashMap<UserId, usize>,
    ids: &ImportIdAllocator<'_>,
    now: DateTime<Utc>,
) -> Result<PlannedImport, DomainError> {
    let (name, description, currency) =
        resolve_group_metadata(None, &doc.group, MetadataUpdateMode::UseExported, overrides)?;

    let mut group = Group {
        id: new_group_id,
        name: name.clone(),
        description,
        currency,
        invite_code,
        created_by: actor.id.clone(),
        member_ids: vec![actor.id.clone()],
        admin_ids: vec![actor.id.clone()],
        pending_members: Vec::new(),
        admin_reveal_own_claims: BTreeSet::new(),
        subgroups: Vec::new(),
        managed_persons: Vec::new(),
        member_subgroups: BTreeMap::new(),
        member_contact_emails: BTreeMap::new(),
        member_avatars: BTreeMap::new(),
        created_at: now,
    };

    let mut summary = GroupImportSummary {
        target_mode: "create_new".to_owned(),
        strategy: None,
        group_name: name,
        ..Default::default()
    };
    let mut warnings: Vec<ImportWarning> = Vec::new();

    populate_fresh_group_contents(
        &mut group,
        &actor.id,
        doc,
        unregistered_strategy,
        allowed_users_by_email,
        user_group_counts,
        ids,
        now,
        &mut summary,
        &mut warnings,
    )
    .map(|new_presents| PlannedImport {
        group,
        new_presents,
        summary,
        warnings,
        displaced_pending_avatars: Vec::new(),
        old_group_avatars: Vec::new(),
    })
}

/// Plans wiping and replacing an existing circle's contents from a validated export document.
///
/// SECURITY INVARIANTS:
/// - Caller MUST be the circle creator (`ensure_can_delete_group`), checked BEFORE `confirm_group_name`.
/// - When `!dry_run`, `confirm_group_name` MUST match the target circle's current exact trimmed name.
/// - Preserves `group.id`, `group.invite_code`, `group.created_by`, `group.created_at`, and keeps
///   `created_by` & `actor` in `member_ids` and `admin_ids` (anti-lockout).
/// - Resets `admin_reveal_own_claims` to empty (default Surprise Shield hidden).
/// - Emits ZERO claim/buyer/purchase counts in `summary`.
#[allow(clippy::too_many_arguments)]
pub fn plan_wipe_import(
    existing_group: &Group,
    existing_presents: &[Present],
    actor: &User,
    doc: &ValidatedExportDocument,
    metadata_mode: MetadataUpdateMode,
    overrides: &GroupMetadataOverrides,
    unregistered_strategy: UnregisteredMemberStrategy,
    confirm_group_name: Option<&str>,
    dry_run: bool,
    allowed_users_by_email: &HashMap<String, User>,
    user_group_counts: &HashMap<UserId, usize>,
    ids: &ImportIdAllocator<'_>,
    now: DateTime<Utc>,
) -> Result<PlannedImport, DomainError> {
    // Authorization MUST precede confirmation check so co-admins/non-admins always get 403.
    ensure_can_delete_group(existing_group, &actor.id)?;
    if !dry_run {
        let confirm = confirm_group_name.unwrap_or("");
        validate_delete_group_confirmation(existing_group, confirm)?;
    }

    let (name, description, currency) =
        resolve_group_metadata(Some(existing_group), &doc.group, metadata_mode, overrides)?;

    let old_group_avatars = existing_group.all_group_avatar_ids();
    let old_presents_count = existing_presents
        .iter()
        .filter(|p| p.group_id == existing_group.id)
        .count();

    let mut group = Group {
        id: existing_group.id.clone(),
        name: name.clone(),
        description,
        currency,
        invite_code: existing_group.invite_code.clone(),
        created_by: existing_group.created_by.clone(),
        member_ids: vec![existing_group.created_by.clone()],
        admin_ids: vec![existing_group.created_by.clone()],
        pending_members: Vec::new(),
        admin_reveal_own_claims: BTreeSet::new(),
        subgroups: Vec::new(),
        managed_persons: Vec::new(),
        member_subgroups: BTreeMap::new(),
        member_contact_emails: BTreeMap::new(),
        member_avatars: BTreeMap::new(),
        created_at: existing_group.created_at,
    };
    if group.add_member(actor.id.clone()) && !group.admin_ids.iter().any(|id| id == &actor.id) {
        group.admin_ids.push(actor.id.clone());
    }

    let mut summary = GroupImportSummary {
        target_mode: "existing".to_owned(),
        strategy: Some(ImportStrategy::Wipe.as_str().to_owned()),
        group_name: name,
        wiped_presents: old_presents_count,
        wiped_subgroups: existing_group.subgroups.len(),
        wiped_managed_persons: existing_group.managed_persons.len(),
        wiped_pending_members: existing_group.pending_members.len(),
        wiped_avatars: old_group_avatars.len(),
        ..Default::default()
    };
    let mut warnings: Vec<ImportWarning> = Vec::new();

    // Existing members of `existing_group` are already counted in `user_group_counts`, so re-adding
    // them to the same group does NOT increase their group count! Deduplicate first in case of
    // legacy duplicate entries in `existing_group.member_ids`.
    let mut adjusted_counts = user_group_counts.clone();
    let existing_unique_members: BTreeSet<&UserId> = existing_group.member_ids.iter().collect();
    for existing_uid in existing_unique_members {
        if let Some(cnt) = adjusted_counts.get_mut(existing_uid) {
            *cnt = cnt.saturating_sub(1);
        }
    }

    let new_presents = populate_fresh_group_contents(
        &mut group,
        &actor.id,
        doc,
        unregistered_strategy,
        allowed_users_by_email,
        &adjusted_counts,
        ids,
        now,
        &mut summary,
        &mut warnings,
    )?;

    summary.wiped_members_removed = existing_group
        .member_ids
        .iter()
        .filter(|uid| !group.is_member(uid))
        .count();

    Ok(PlannedImport {
        group,
        new_presents,
        summary,
        warnings,
        displaced_pending_avatars: Vec::new(),
        old_group_avatars,
    })
}

/// Shared fresh-group population logic used by both `plan_create_new_import` and `plan_wipe_import`.
#[allow(clippy::too_many_arguments)]
fn populate_fresh_group_contents(
    group: &mut Group,
    actor_id: &UserId,
    doc: &ValidatedExportDocument,
    unregistered_strategy: UnregisteredMemberStrategy,
    allowed_users_by_email: &HashMap<String, User>,
    user_group_counts: &HashMap<UserId, usize>,
    ids: &ImportIdAllocator<'_>,
    now: DateTime<Utc>,
    summary: &mut GroupImportSummary,
    warnings: &mut Vec<ImportWarning>,
) -> Result<Vec<Present>, DomainError> {
    // 1. Subgroups
    let mut sg_ref_to_id: HashMap<String, SubgroupId> = HashMap::new();
    for sg in &doc.subgroups {
        let new_id = (ids.next_subgroup_id)();
        sg_ref_to_id.insert(sg.ref_id.clone(), new_id.clone());
        group.subgroups.push(Subgroup {
            id: new_id,
            name: sg.name.clone(),
            description: sg.description.clone(),
            avatar_id: None,
            created_by: actor_id.clone(),
            created_at: now,
        });
        summary.subgroups_created += 1;
    }

    // 2. Members
    let mut member_ref_to_target: HashMap<String, ResolvedMemberTarget> = HashMap::new();
    let mut active_emails: BTreeSet<String> = BTreeSet::new();
    let mut group_limit_warning_idx: HashMap<String, usize> = HashMap::new();
    // Seed active_emails with preserved creator/actor emails if known in allowed_users_by_email
    for (email, u) in allowed_users_by_email {
        if group.is_member(&u.id) {
            active_emails.insert(email.clone());
        }
    }

    for m in &doc.members {
        let resolved_sg = m
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();

        if let Some(user) = allowed_users_by_email.get(&m.email) {
            let already_in = group.is_member(&user.id);
            if !already_in {
                let current_count = user_group_counts.get(&user.id).copied().unwrap_or(0);
                if current_count >= MAX_GROUPS_PER_USER {
                    let idx = warnings.len();
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::MemberSkippedGroupLimit,
                        message: format!(
                            "Could not enroll '{}' automatically because of group membership limits.",
                            m.name
                        ),
                        subject: Some(m.email.clone()),
                        count: None,
                    });
                    group_limit_warning_idx.insert(m.email.clone(), idx);
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::SkippedGroupLimit {
                            email: m.email.clone(),
                        },
                    );
                    continue;
                }
                group.add_member(user.id.clone());
                summary.members_added += 1;
            } else {
                summary.members_existing += 1;
            }
            active_emails.insert(m.email.clone());

            if m.is_admin
                && user.id != group.created_by
                && !group.admin_ids.iter().any(|id| id == &user.id)
            {
                group.admin_ids.push(user.id.clone());
            }
            if let Some(sg_id) = resolved_sg {
                group.member_subgroups.insert(user.id.clone(), sg_id);
            }
            if let Some(ref contact) = m.contact_email {
                group
                    .member_contact_emails
                    .insert(user.id.clone(), contact.clone());
            }
            member_ref_to_target.insert(
                m.ref_id.clone(),
                ResolvedMemberTarget::AccountUser(user.id.clone()),
            );
        } else {
            match unregistered_strategy {
                UnregisteredMemberStrategy::PendingMember => {
                    let pending_id = (ids.next_pending_member_id)();
                    group.pending_members.push(PendingMember {
                        id: pending_id,
                        email: m.email.clone(),
                        name: m.name.clone(),
                        subgroup_id: resolved_sg,
                        make_admin: m.is_admin,
                        avatar_id: None,
                        added_by: actor_id.clone(),
                        created_at: now,
                        last_invited_at: None,
                        invite_sent_count: 0,
                    });
                    summary.members_imported_as_pending += 1;
                    summary.pending_members_created += 1;
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::UnresolvedPending {
                            email: m.email.clone(),
                        },
                    );
                }
                UnregisteredMemberStrategy::ManagedPerson => {
                    let mp_id = (ids.next_managed_person_id)();
                    group.managed_persons.push(ManagedPerson {
                        id: mp_id.clone(),
                        name: m.name.clone(),
                        email: Some(m.email.clone()),
                        notes: String::new(),
                        subgroup_id: resolved_sg,
                        is_minor: false,
                        parental_consent_attested: false,
                        avatar_id: None,
                        created_by: actor_id.clone(),
                        created_at: now,
                    });
                    summary.members_imported_as_managed_persons += 1;
                    summary.managed_persons_created += 1;
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::MemberImportedAsManagedPerson,
                        message: format!(
                            "Imported '{}' ({}) as a non-login person so their wishes are preserved.",
                            m.name, m.email
                        ),
                        subject: Some(m.email.clone()),
                        count: None,
                    });
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::ManagedPerson(mp_id),
                    );
                }
            }
        }
    }

    // 3. Pending members (resolve to co-member if registered, else keep pending; never duplicate active member)
    for pm in &doc.pending_members {
        if active_emails.contains(&pm.email) {
            warnings.push(ImportWarning {
                code: ImportWarningCode::PendingMemberSkippedActiveMember,
                message: format!(
                    "Skipped pending invitation for '{}' because they are already an active member.",
                    pm.email
                ),
                subject: Some(pm.email.clone()),
                count: None,
            });
            continue;
        }
        let resolved_sg = pm
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();

        if let Some(user) = allowed_users_by_email.get(&pm.email) {
            if !group.is_member(&user.id) {
                let current_count = user_group_counts.get(&user.id).copied().unwrap_or(0);
                if current_count >= MAX_GROUPS_PER_USER {
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::MemberSkippedGroupLimit,
                        message: format!(
                            "Could not enroll '{}' automatically because of group membership limits.",
                            pm.name
                        ),
                        subject: Some(pm.email.clone()),
                        count: None,
                    });
                    continue;
                }
                group.add_member(user.id.clone());
                summary.members_added += 1;
                active_emails.insert(pm.email.clone());
                if pm.make_admin
                    && user.id != group.created_by
                    && !group.admin_ids.iter().any(|id| id == &user.id)
                {
                    group.admin_ids.push(user.id.clone());
                }
                if let Some(sg_id) = resolved_sg {
                    group.member_subgroups.insert(user.id.clone(), sg_id);
                }
                continue;
            } else {
                continue;
            }
        }

        if !group
            .pending_members
            .iter()
            .any(|existing| existing.email.trim().eq_ignore_ascii_case(&pm.email))
        {
            group.pending_members.push(PendingMember {
                id: (ids.next_pending_member_id)(),
                email: pm.email.clone(),
                name: pm.name.clone(),
                subgroup_id: resolved_sg,
                make_admin: pm.make_admin,
                avatar_id: None,
                added_by: actor_id.clone(),
                created_at: now,
                last_invited_at: None,
                invite_sent_count: 0,
            });
            summary.pending_members_created += 1;
        }
    }

    // 4. Managed persons
    let mut mp_ref_to_id: HashMap<String, ManagedPersonId> = HashMap::new();
    for mp in &doc.managed_persons {
        let new_id = (ids.next_managed_person_id)();
        let resolved_sg = mp
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();
        mp_ref_to_id.insert(mp.ref_id.clone(), new_id.clone());
        group.managed_persons.push(ManagedPerson {
            id: new_id,
            name: mp.name.clone(),
            email: if mp.is_minor { None } else { mp.email.clone() },
            notes: mp.notes.clone(),
            subgroup_id: resolved_sg,
            is_minor: mp.is_minor,
            parental_consent_attested: mp.is_minor && mp.parental_consent_attested,
            avatar_id: None,
            created_by: actor_id.clone(),
            created_at: now,
        });
        summary.managed_persons_created += 1;
    }

    // 5. Presents (always unclaimed & unpurchased)
    let mut new_presents = Vec::new();
    let mut skipped_unregistered_by_email: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_group_limit_by_email: BTreeMap<String, usize> = BTreeMap::new();
    for p in &doc.presents {
        let (recipient_id, target) = match &p.recipient {
            ExportedRecipientRef::Member { ref_id } => match member_ref_to_target.get(ref_id) {
                Some(ResolvedMemberTarget::AccountUser(uid)) => {
                    (uid.clone(), RecipientTarget::AccountUser(uid.clone()))
                }
                Some(ResolvedMemberTarget::ManagedPerson(mp_id)) => (
                    actor_id.clone(),
                    RecipientTarget::ManagedPerson(mp_id.clone()),
                ),
                Some(ResolvedMemberTarget::UnresolvedPending { email }) => {
                    *skipped_unregistered_by_email
                        .entry(email.clone())
                        .or_insert(0) += 1;
                    summary.presents_skipped_unregistered += 1;
                    continue;
                }
                Some(ResolvedMemberTarget::SkippedGroupLimit { email }) => {
                    *skipped_group_limit_by_email
                        .entry(email.clone())
                        .or_insert(0) += 1;
                    summary.presents_skipped_unregistered += 1;
                    continue;
                }
                None => continue,
            },
            ExportedRecipientRef::ManagedPerson { ref_id } => match mp_ref_to_id.get(ref_id) {
                Some(mp_id) => (
                    actor_id.clone(),
                    RecipientTarget::ManagedPerson(mp_id.clone()),
                ),
                None => continue,
            },
            ExportedRecipientRef::Subgroup { ref_id } => match sg_ref_to_id.get(ref_id) {
                Some(sg_id) => (actor_id.clone(), RecipientTarget::Subgroup(sg_id.clone())),
                None => continue,
            },
        };

        new_presents.push(Present {
            id: (ids.next_present_id)(),
            group_id: group.id.clone(),
            recipient_id,
            recipient_target: Some(target),
            created_by: Some(actor_id.clone()),
            name: p.name.clone(),
            description: p.description.clone(),
            url: p.url.clone(),
            image_url: p.image_url.clone(),
            price_cents: p.price_cents,
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        });
        summary.presents_created += 1;
    }

    for (email, count) in skipped_group_limit_by_email {
        if let Some(&idx) = group_limit_warning_idx.get(&email)
            && let Some(w) = warnings.get_mut(idx)
        {
            w.count = Some(count);
        }
    }

    for (email, count) in skipped_unregistered_by_email {
        warnings.push(ImportWarning {
            code: ImportWarningCode::UnregisteredMemberWishesSkipped,
            message: format!(
                "Skipped {count} wish(es) for '{email}' because they have not signed in yet. Re-import in Merge mode after they join to restore them without duplicates."
            ),
            subject: Some(email),
            count: Some(count),
        });
    }

    check_final_group_caps(group, new_presents.len())?;
    Ok(new_presents)
}

/// Plans merging a validated export document into an existing group.
///
/// SECURITY, PRIVACY & IDEMPOTENCY INVARIANTS:
/// - Caller MUST be a group admin (`ensure_group_admin`).
/// - Preserves 100% of existing presents, claims, purchases, budgets, avatars, and existing
///   members/admins (additive only; never demotes or removes existing members, and never
///   silently promotes an existing non-admin to admin).
/// - Zero-oracle subgroup assignment: existing members already in a subgroup keep their subgroup;
///   unassigned existing members are checked against `ensure_assign_subgroup_oracle_safe` (both
///   pre- and post-merge actor subgroup!) BEFORE ever inspecting `existing_presents`.
/// - Idempotent multiset deduplication for presents by `(effective_target, name_lower, url)`.
#[allow(clippy::too_many_arguments)]
pub fn plan_merge_import(
    existing_group: &Group,
    existing_presents: &[Present],
    actor: &User,
    doc: &ValidatedExportDocument,
    metadata_mode: MetadataUpdateMode,
    overrides: &GroupMetadataOverrides,
    unregistered_strategy: UnregisteredMemberStrategy,
    allowed_users_by_email: &HashMap<String, User>,
    user_group_counts: &HashMap<UserId, usize>,
    ids: &ImportIdAllocator<'_>,
    now: DateTime<Utc>,
) -> Result<PlannedImport, DomainError> {
    ensure_group_admin(existing_group, &actor.id)?;

    let (name, description, currency) =
        resolve_group_metadata(Some(existing_group), &doc.group, metadata_mode, overrides)?;

    let mut group = existing_group.clone();
    group.name = name.clone();
    group.description = description;
    group.currency = currency;

    let mut summary = GroupImportSummary {
        target_mode: "existing".to_owned(),
        strategy: Some(ImportStrategy::Merge.as_str().to_owned()),
        group_name: name,
        ..Default::default()
    };
    let mut warnings: Vec<ImportWarning> = Vec::new();
    let mut displaced_pending_avatars: BTreeSet<AvatarId> = BTreeSet::new();

    // 1. Subgroups: 1-to-1 match by case-insensitive trimmed name
    let mut sg_ref_to_id: HashMap<String, SubgroupId> = HashMap::new();
    let mut claimed_existing_sgs: BTreeSet<SubgroupId> = BTreeSet::new();
    for exp_sg in &doc.subgroups {
        let needle = exp_sg.name.trim().to_lowercase();
        let matched_idx = group.subgroups.iter().position(|existing_sg| {
            !claimed_existing_sgs.contains(&existing_sg.id)
                && existing_sg.name.trim().to_lowercase() == needle
        });
        if let Some(idx) = matched_idx {
            let sg_id = group.subgroups[idx].id.clone();
            claimed_existing_sgs.insert(sg_id.clone());
            if group.subgroups[idx].description.trim().is_empty() && !exp_sg.description.is_empty()
            {
                group.subgroups[idx].description = exp_sg.description.clone();
            }
            sg_ref_to_id.insert(exp_sg.ref_id.clone(), sg_id);
            summary.subgroups_matched += 1;
        } else {
            let new_id = (ids.next_subgroup_id)();
            claimed_existing_sgs.insert(new_id.clone());
            group.subgroups.push(Subgroup {
                id: new_id.clone(),
                name: exp_sg.name.clone(),
                description: exp_sg.description.clone(),
                avatar_id: None,
                created_by: actor.id.clone(),
                created_at: now,
            });
            sg_ref_to_id.insert(exp_sg.ref_id.clone(), new_id);
            summary.subgroups_created += 1;
        }
    }

    // Determine actor's planned subgroup up front so a single-request merge cannot assign actor
    // into an existing subgroup AND pull another existing member into that same subgroup in one request.
    let mut planned_actor_subgroup = existing_group.user_subgroup_id(&actor.id).cloned();
    if planned_actor_subgroup.is_none() {
        let actor_email = actor.email.trim().to_ascii_lowercase();
        if let Some(actor_entry) = doc.members.iter().find(|m| m.email == actor_email)
            && let Some(sg_ref) = actor_entry.subgroup_ref.as_ref()
            && let Some(sg_id) = sg_ref_to_id.get(sg_ref)
            && can_assign_member_to_subgroup(&actor.id, Some(sg_id), existing_presents).is_ok()
        {
            planned_actor_subgroup = Some(sg_id.clone());
        }
    }

    // Track all active member emails to prevent inserting a PendingMember matching an active member
    let mut active_emails: BTreeSet<String> = BTreeSet::new();
    for (email, u) in allowed_users_by_email {
        if group.is_member(&u.id) {
            active_emails.insert(email.clone());
        }
    }

    // Shared 1-to-1 claim set across BOTH Step 2 (unregistered -> ManagedPerson) and Step 4 (managed_persons)
    let mut claimed_existing_mps: BTreeSet<ManagedPersonId> = BTreeSet::new();

    // 2. Members
    let mut member_ref_to_target: HashMap<String, ResolvedMemberTarget> = HashMap::new();
    let mut group_limit_warning_idx: HashMap<String, usize> = HashMap::new();
    for m in &doc.members {
        let resolved_sg = m
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();

        if let Some(user) = allowed_users_by_email.get(&m.email) {
            if group.is_member(&user.id) {
                summary.members_existing += 1;
                active_emails.insert(m.email.clone());

                // Existing member subgroup assignment: NEVER overwrite existing subgroup;
                // if unassigned, enforce zero-oracle guard BEFORE inspecting claims!
                // Brand-new subgroups created during this merge have zero existing presents,
                // so assigning existing unassigned co-members into them has zero claim oracle.
                if !group.member_subgroups.contains_key(&user.id)
                    && let Some(ref target_sg) = resolved_sg
                {
                    let is_existing_subgroup = existing_group.find_subgroup(target_sg).is_some();
                    let violates_pre = ensure_assign_subgroup_oracle_safe(
                        &actor.id,
                        &user.id,
                        Some(target_sg),
                        existing_group,
                    )
                    .is_err();
                    let violates_post = is_existing_subgroup
                        && user.id != actor.id
                        && planned_actor_subgroup.as_ref() == Some(target_sg);

                    if violates_pre || violates_post {
                        warnings.push(ImportWarning {
                            code: ImportWarningCode::SubgroupAssignmentSkippedSurpriseShield,
                            message: format!(
                                "Skipped assigning '{}' to your family/subgroup to preserve Surprise Shield privacy.",
                                user.name
                            ),
                            subject: Some(m.email.clone()),
                            count: None,
                        });
                    } else if can_assign_member_to_subgroup(
                        &user.id,
                        Some(target_sg),
                        existing_presents,
                    )
                    .is_err()
                    {
                        warnings.push(ImportWarning {
                            code: ImportWarningCode::SubgroupAssignmentSkippedClaimConflict,
                            message: format!(
                                "Skipped assigning '{}' to a family/subgroup because they hold an active gift claim for that family.",
                                user.name
                            ),
                            subject: Some(m.email.clone()),
                            count: None,
                        });
                    } else {
                        group.member_subgroups.insert(user.id.clone(), target_sg.clone());
                    }
                }

                // Backfill contact email only if missing; NEVER silently promote existing non-admin!
                if !group.member_contact_emails.contains_key(&user.id)
                    && let Some(ref contact) = m.contact_email
                {
                    group
                        .member_contact_emails
                        .insert(user.id.clone(), contact.clone());
                }

                // Clean up any stale pending invite matching this active member (promoting pending avatar if absent)
                cleanup_pending_for_active_email(
                    &mut group,
                    &user.id,
                    &m.email,
                    &mut displaced_pending_avatars,
                );

                member_ref_to_target.insert(
                    m.ref_id.clone(),
                    ResolvedMemberTarget::AccountUser(user.id.clone()),
                );
            } else {
                // Registered co-member not yet in this group
                let current_count = user_group_counts.get(&user.id).copied().unwrap_or(0);
                if current_count >= MAX_GROUPS_PER_USER {
                    let idx = warnings.len();
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::MemberSkippedGroupLimit,
                        message: format!(
                            "Could not enroll '{}' automatically because of group membership limits.",
                            m.name
                        ),
                        subject: Some(m.email.clone()),
                        count: None,
                    });
                    group_limit_warning_idx.insert(m.email.clone(), idx);
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::SkippedGroupLimit {
                            email: m.email.clone(),
                        },
                    );
                    continue;
                }
                group.add_member(user.id.clone());
                summary.members_added += 1;
                active_emails.insert(m.email.clone());

                if m.is_admin
                    && user.id != group.created_by
                    && !group.admin_ids.iter().any(|id| id == &user.id)
                {
                    group.admin_ids.push(user.id.clone());
                }
                // Newly added member holds zero claims in this group; safe to assign subgroup
                if let Some(sg_id) = resolved_sg {
                    group.member_subgroups.insert(user.id.clone(), sg_id);
                }
                if let Some(ref contact) = m.contact_email {
                    group
                        .member_contact_emails
                        .insert(user.id.clone(), contact.clone());
                }
                cleanup_pending_for_active_email(
                    &mut group,
                    &user.id,
                    &m.email,
                    &mut displaced_pending_avatars,
                );

                member_ref_to_target.insert(
                    m.ref_id.clone(),
                    ResolvedMemberTarget::AccountUser(user.id.clone()),
                );
            }
        } else {
            match unregistered_strategy {
                UnregisteredMemberStrategy::PendingMember => {
                    if let Some(existing_pm) = group
                        .pending_members
                        .iter_mut()
                        .find(|pm| pm.email.trim().eq_ignore_ascii_case(&m.email))
                    {
                        if existing_pm.subgroup_id.is_none() && resolved_sg.is_some() {
                            existing_pm.subgroup_id = resolved_sg;
                        }
                        summary.pending_members_existing += 1;
                    } else {
                        group.pending_members.push(PendingMember {
                            id: (ids.next_pending_member_id)(),
                            email: m.email.clone(),
                            name: m.name.clone(),
                            subgroup_id: resolved_sg,
                            make_admin: m.is_admin,
                            avatar_id: None,
                            added_by: actor.id.clone(),
                            created_at: now,
                            last_invited_at: None,
                            invite_sent_count: 0,
                        });
                        summary.members_imported_as_pending += 1;
                        summary.pending_members_created += 1;
                    }
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::UnresolvedPending {
                            email: m.email.clone(),
                        },
                    );
                }
                UnregisteredMemberStrategy::ManagedPerson => {
                    let (mp_id, created) = match_or_create_managed_person(
                        &mut group,
                        &actor.id,
                        &m.name,
                        Some(&m.email),
                        "",
                        resolved_sg,
                        false,
                        false,
                        &mut claimed_existing_mps,
                        ids,
                        now,
                        &mut summary,
                    );
                    if created {
                        summary.members_imported_as_managed_persons += 1;
                        warnings.push(ImportWarning {
                            code: ImportWarningCode::MemberImportedAsManagedPerson,
                            message: format!(
                                "Imported '{}' ({}) as a non-login person so their wishes are preserved.",
                                m.name, m.email
                            ),
                            subject: Some(m.email.clone()),
                            count: None,
                        });
                    }
                    member_ref_to_target.insert(
                        m.ref_id.clone(),
                        ResolvedMemberTarget::ManagedPerson(mp_id),
                    );
                }
            }
        }
    }

    // 3. Pending members (never duplicate active members!)
    for pm in &doc.pending_members {
        if active_emails.contains(&pm.email) {
            warnings.push(ImportWarning {
                code: ImportWarningCode::PendingMemberSkippedActiveMember,
                message: format!(
                    "Skipped pending invitation for '{}' because they are already an active member.",
                    pm.email
                ),
                subject: Some(pm.email.clone()),
                count: None,
            });
            continue;
        }
        let resolved_sg = pm
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();

        if let Some(user) = allowed_users_by_email.get(&pm.email) {
            if !group.is_member(&user.id) {
                let current_count = user_group_counts.get(&user.id).copied().unwrap_or(0);
                if current_count >= MAX_GROUPS_PER_USER {
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::MemberSkippedGroupLimit,
                        message: format!(
                            "Could not enroll '{}' automatically because of group membership limits.",
                            pm.name
                        ),
                        subject: Some(pm.email.clone()),
                        count: None,
                    });
                    continue;
                }
                group.add_member(user.id.clone());
                summary.members_added += 1;
                active_emails.insert(pm.email.clone());
                if pm.make_admin
                    && user.id != group.created_by
                    && !group.admin_ids.iter().any(|id| id == &user.id)
                {
                    group.admin_ids.push(user.id.clone());
                }
                if let Some(sg_id) = resolved_sg {
                    group.member_subgroups.insert(user.id.clone(), sg_id);
                }
                cleanup_pending_for_active_email(
                    &mut group,
                    &user.id,
                    &pm.email,
                    &mut displaced_pending_avatars,
                );
                continue;
            } else {
                continue;
            }
        }

        if let Some(existing_pm) = group
            .pending_members
            .iter_mut()
            .find(|existing| existing.email.trim().eq_ignore_ascii_case(&pm.email))
        {
            if existing_pm.subgroup_id.is_none() && resolved_sg.is_some() {
                existing_pm.subgroup_id = resolved_sg;
            }
            summary.pending_members_existing += 1;
        } else {
            group.pending_members.push(PendingMember {
                id: (ids.next_pending_member_id)(),
                email: pm.email.clone(),
                name: pm.name.clone(),
                subgroup_id: resolved_sg,
                make_admin: pm.make_admin,
                avatar_id: None,
                added_by: actor.id.clone(),
                created_at: now,
                last_invited_at: None,
                invite_sent_count: 0,
            });
            summary.pending_members_created += 1;
        }
    }

    // 4. Managed persons (1-to-1 match by email -> (name_lower, subgroup_id) -> name_lower)
    let mut mp_ref_to_id: HashMap<String, ManagedPersonId> = HashMap::new();
    for mp in &doc.managed_persons {
        let resolved_sg = mp
            .subgroup_ref
            .as_ref()
            .and_then(|r| sg_ref_to_id.get(r))
            .cloned();
        let (mp_id, _created) = match_or_create_managed_person(
            &mut group,
            &actor.id,
            &mp.name,
            mp.email.as_deref(),
            &mp.notes,
            resolved_sg,
            mp.is_minor,
            mp.parental_consent_attested,
            &mut claimed_existing_mps,
            ids,
            now,
            &mut summary,
        );
        mp_ref_to_id.insert(mp.ref_id.clone(), mp_id);
    }

    // 5. Presents: multiset deduplication preserving 100% of existing presents & claims
    let mut existing_counts: HashMap<(String, String, String, String), usize> = HashMap::new();
    let mut existing_group_present_count = 0usize;
    for p in existing_presents {
        if p.group_id != group.id {
            continue;
        }
        existing_group_present_count += 1;
        let target = p.effective_target();
        let key = (
            target.kind_str().to_owned(),
            target.id_str().to_owned(),
            p.name.trim().to_lowercase(),
            p.url.trim().to_owned(),
        );
        *existing_counts.entry(key).or_insert(0) += 1;
    }

    let mut new_presents = Vec::new();
    let mut skipped_unregistered_by_email: BTreeMap<String, usize> = BTreeMap::new();
    let mut skipped_group_limit_by_email: BTreeMap<String, usize> = BTreeMap::new();
    for p in &doc.presents {
        let (recipient_id, target) = match &p.recipient {
            ExportedRecipientRef::Member { ref_id } => match member_ref_to_target.get(ref_id) {
                Some(ResolvedMemberTarget::AccountUser(uid)) => {
                    (uid.clone(), RecipientTarget::AccountUser(uid.clone()))
                }
                Some(ResolvedMemberTarget::ManagedPerson(mp_id)) => (
                    actor.id.clone(),
                    RecipientTarget::ManagedPerson(mp_id.clone()),
                ),
                Some(ResolvedMemberTarget::UnresolvedPending { email }) => {
                    *skipped_unregistered_by_email
                        .entry(email.clone())
                        .or_insert(0) += 1;
                    summary.presents_skipped_unregistered += 1;
                    continue;
                }
                Some(ResolvedMemberTarget::SkippedGroupLimit { email }) => {
                    *skipped_group_limit_by_email
                        .entry(email.clone())
                        .or_insert(0) += 1;
                    summary.presents_skipped_unregistered += 1;
                    continue;
                }
                None => continue,
            },
            ExportedRecipientRef::ManagedPerson { ref_id } => match mp_ref_to_id.get(ref_id) {
                Some(mp_id) => (
                    actor.id.clone(),
                    RecipientTarget::ManagedPerson(mp_id.clone()),
                ),
                None => continue,
            },
            ExportedRecipientRef::Subgroup { ref_id } => match sg_ref_to_id.get(ref_id) {
                Some(sg_id) => (actor.id.clone(), RecipientTarget::Subgroup(sg_id.clone())),
                None => continue,
            },
        };

        let dedup_key = (
            target.kind_str().to_owned(),
            target.id_str().to_owned(),
            p.name.trim().to_lowercase(),
            p.url.trim().to_owned(),
        );
        if let Some(remaining) = existing_counts.get_mut(&dedup_key)
            && *remaining > 0
        {
            *remaining -= 1;
            summary.presents_skipped_duplicate += 1;
            continue;
        }

        new_presents.push(Present {
            id: (ids.next_present_id)(),
            group_id: group.id.clone(),
            recipient_id,
            recipient_target: Some(target),
            created_by: Some(actor.id.clone()),
            name: p.name.clone(),
            description: p.description.clone(),
            url: p.url.clone(),
            image_url: p.image_url.clone(),
            price_cents: p.price_cents,
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        });
        summary.presents_created += 1;
    }

    for (email, count) in skipped_group_limit_by_email {
        if let Some(&idx) = group_limit_warning_idx.get(&email)
            && let Some(w) = warnings.get_mut(idx)
        {
            w.count = Some(count);
        }
    }

    for (email, count) in skipped_unregistered_by_email {
        warnings.push(ImportWarning {
            code: ImportWarningCode::UnregisteredMemberWishesSkipped,
            message: format!(
                "Skipped {count} wish(es) for '{email}' because they have not signed in yet. Re-import in Merge mode after they join to restore them without duplicates."
            ),
            subject: Some(email),
            count: Some(count),
        });
    }

    check_final_group_caps(&group, existing_group_present_count + new_presents.len())?;

    Ok(PlannedImport {
        group,
        new_presents,
        summary,
        warnings,
        displaced_pending_avatars: displaced_pending_avatars.into_iter().collect(),
        old_group_avatars: Vec::new(),
    })
}

fn cleanup_pending_for_active_email(
    group: &mut Group,
    user_id: &UserId,
    normalized_email: &str,
    displaced_avatars: &mut BTreeSet<AvatarId>,
) {
    let mut retained = Vec::with_capacity(group.pending_members.len());
    for pm in group.pending_members.drain(..) {
        if pm.email.trim().eq_ignore_ascii_case(normalized_email) {
            if let Some(aid) = pm.avatar_id {
                if !group.member_avatars.contains_key(user_id) {
                    group.member_avatars.insert(user_id.clone(), aid);
                } else {
                    displaced_avatars.insert(aid);
                }
            }
        } else {
            retained.push(pm);
        }
    }
    group.pending_members = retained;
    if let Some(live_aid) = group.member_avatars.get(user_id) {
        displaced_avatars.remove(live_aid);
    }
}

#[allow(clippy::too_many_arguments)]
fn match_or_create_managed_person(
    group: &mut Group,
    actor_id: &UserId,
    name: &str,
    email: Option<&str>,
    notes: &str,
    subgroup_id: Option<SubgroupId>,
    is_minor: bool,
    parental_consent_attested: bool,
    claimed_existing: &mut BTreeSet<ManagedPersonId>,
    ids: &ImportIdAllocator<'_>,
    now: DateTime<Utc>,
    summary: &mut GroupImportSummary,
) -> (ManagedPersonId, bool) {
    let name_lower = name.trim().to_lowercase();
    let email_lower = email
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let emails_compatible = |existing: &ManagedPerson| -> bool {
        match (
            existing
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            email_lower.as_deref(),
        ) {
            (Some(ex_em), Some(new_em)) => ex_em.eq_ignore_ascii_case(new_em),
            _ => true,
        }
    };

    let matched_idx = email_lower
        .as_ref()
        .and_then(|em| {
            group.managed_persons.iter().position(|existing| {
                !claimed_existing.contains(&existing.id)
                    && existing.is_minor == is_minor
                    && existing
                        .email
                        .as_ref()
                        .is_some_and(|e| e.trim().eq_ignore_ascii_case(em))
            })
        })
        .or_else(|| {
            group.managed_persons.iter().position(|existing| {
                !claimed_existing.contains(&existing.id)
                    && existing.is_minor == is_minor
                    && emails_compatible(existing)
                    && existing.name.trim().to_lowercase() == name_lower
                    && existing.subgroup_id == subgroup_id
            })
        })
        .or_else(|| {
            group.managed_persons.iter().position(|existing| {
                !claimed_existing.contains(&existing.id)
                    && existing.is_minor == is_minor
                    && emails_compatible(existing)
                    && existing.name.trim().to_lowercase() == name_lower
            })
        });

    if let Some(idx) = matched_idx {
        let mp = &mut group.managed_persons[idx];
        claimed_existing.insert(mp.id.clone());
        if mp.notes.trim().is_empty() && !notes.trim().is_empty() {
            mp.notes = notes.trim().to_owned();
        }
        if mp.subgroup_id.is_none() && subgroup_id.is_some() {
            mp.subgroup_id = subgroup_id;
        }
        // Respect COPPA: NEVER backfill email onto an existing minor profile!
        if !mp.is_minor
            && !is_minor
            && mp.email.is_none()
            && let Some(em) = email_lower
        {
            mp.email = Some(em);
        }
        summary.managed_persons_matched += 1;
        (mp.id.clone(), false)
    } else {
        let new_id = (ids.next_managed_person_id)();
        claimed_existing.insert(new_id.clone());
        group.managed_persons.push(ManagedPerson {
            id: new_id.clone(),
            name: name.to_owned(),
            email: if is_minor {
                None
            } else {
                email_lower
            },
            notes: notes.to_owned(),
            subgroup_id,
            is_minor,
            parental_consent_attested: is_minor && parental_consent_attested,
            avatar_id: None,
            created_by: actor_id.clone(),
            created_at: now,
        });
        summary.managed_persons_created += 1;
        (new_id, true)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn test_user(id: &str, email: &str, name: &str) -> User {
        let now = Utc::now();
        User {
            id: UserId::new(id),
            google_sub: format!("sub-{id}"),
            email: email.to_owned(),
            name: name.to_owned(),
            avatar_url: Some("https://lh3.googleusercontent.com/secret-oauth.png".to_owned()),
            custom_avatar_id: Some(AvatarId::new(format!("avt-user-{id}"))),
            created_at: now,
            updated_at: now,
        }
    }

    fn make_allocator() -> (
        impl Fn() -> SubgroupId,
        impl Fn() -> ManagedPersonId,
        impl Fn() -> PendingMemberId,
        impl Fn() -> PresentId,
    ) {
        let c1 = AtomicUsize::new(1);
        let c2 = AtomicUsize::new(1);
        let c3 = AtomicUsize::new(1);
        let c4 = AtomicUsize::new(1);
        (
            move || SubgroupId::new(format!("sg-new-{}", c1.fetch_add(1, Ordering::Relaxed))),
            move || ManagedPersonId::new(format!("mp-new-{}", c2.fetch_add(1, Ordering::Relaxed))),
            move || PendingMemberId::new(format!("pm-new-{}", c3.fetch_add(1, Ordering::Relaxed))),
            move || PresentId::new(format!("pr-new-{}", c4.fetch_add(1, Ordering::Relaxed))),
        )
    }

    #[test]
    fn filename_slug_prevents_header_injection_and_handles_non_latin() {
        assert_eq!(
            sanitize_export_filename_slug("Family Holidays 2026!"),
            "family-holidays-2026"
        );
        assert_eq!(
            sanitize_export_filename_slug("evil\"\r\nX-Injected: 1/../../etc"),
            "evil-x-injected-1-etc"
        );
        assert_eq!(sanitize_export_filename_slug("العائلة"), "group");
        assert_eq!(
            build_export_filename("Navidad 2026"),
            "apresentforall-navidad-2026-export.json"
        );
    }

    #[test]
    fn export_enforces_unconditional_surprise_shield_non_interference() {
        let now = Utc::now();
        let alice = test_user("u-alice", "alice@example.com", "Alice");
        let bob = test_user("u-bob", "bob@example.com", "Bob");

        let mut group = Group {
            id: GroupId::new("g-1"),
            name: "Holiday Circle".to_owned(),
            description: "Annual exchange".to_owned(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("SECRET99"),
            created_by: alice.id.clone(),
            member_ids: vec![alice.id.clone(), bob.id.clone()],
            admin_ids: vec![alice.id.clone()],
            pending_members: Vec::new(),
            // Even when admin Alice explicitly enables reveal_own_claims!
            admin_reveal_own_claims: BTreeSet::from([alice.id.clone()]),
            subgroups: vec![Subgroup {
                id: SubgroupId::new("sg-1"),
                name: "Rivera Family".to_owned(),
                description: "Parents & kids".to_owned(),
                avatar_id: None,
                created_by: alice.id.clone(),
                created_at: now,
            }],
            managed_persons: vec![ManagedPerson {
                id: ManagedPersonId::new("mp-1"),
                name: "Leo".to_owned(),
                email: None,
                notes: "Age 6".to_owned(),
                subgroup_id: Some(SubgroupId::new("sg-1")),
                is_minor: true,
                parental_consent_attested: true,
                avatar_id: Some(AvatarId::new("avt-mp-1")),
                created_by: alice.id.clone(),
                created_at: now,
            }],
            member_subgroups: BTreeMap::from([(alice.id.clone(), SubgroupId::new("sg-1"))]),
            member_contact_emails: BTreeMap::from([(
                alice.id.clone(),
                "alice-contact@example.com".to_owned(),
            )]),
            member_avatars: BTreeMap::from([(alice.id.clone(), AvatarId::new("avt-grp-alice"))]),
            created_at: now,
        };

        let unclaimed = vec![Present {
            id: PresentId::new("p-1"),
            group_id: group.id.clone(),
            recipient_id: alice.id.clone(),
            recipient_target: Some(RecipientTarget::AccountUser(alice.id.clone())),
            created_by: Some(alice.id.clone()),
            name: "Ceramic Kettle".to_owned(),
            description: "Matte cream".to_owned(),
            url: "https://store.example.com/kettle".to_owned(),
            image_url: None,
            price_cents: Some(4999),
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        }];

        let carol = test_user("u-carol", "carol@example.com", "Carol");
        group.member_ids.push(carol.id.clone());
        let members = [alice.clone(), bob.clone(), carol.clone()];
        let mut claimed = unclaimed.clone();
        claimed[0].claimed_by = Some(bob.id.clone());
        claimed[0].claimed_at = Some(now);
        claimed[0].purchased = true;

        let export = |presents: &[Present]| {
            let document = build_group_export(&group, &alice.id, &members, presents, now).unwrap();
            serde_json::to_string(&document).unwrap()
        };
        let wire = export(&unclaimed);
        assert_eq!(wire, export(&claimed));
        claimed[0].co_buyers = Some(vec![carol.id]);
        assert_eq!(wire, export(&claimed));
        for forbidden in [
            "claimed_by",
            "claimed_at",
            "co_buyers",
            "shared_purchase",
            "purchased",
            "SECRET99",
            "sub-u-alice",
            "avt-grp-alice",
            "avt-mp-1",
            "avt-user-u-alice",
            "secret-oauth.png",
            "admin_reveal_own_claims",
            "budget",
        ] {
            assert!(
                !wire.contains(forbidden),
                "export JSON must never contain '{forbidden}'"
            );
        }

        // Non-admin Bob must receive Forbidden
        let bob_id = bob.id.clone();
        let err = build_group_export(&group, &bob_id, &members, &claimed, now).unwrap_err();
        assert_eq!(err, DomainError::Forbidden);

        // Non-member receives NotGroupMember
        group.member_ids.pop();
        let err = build_group_export(&group, &UserId::new("u-stranger"), &[], &claimed, now)
            .unwrap_err();
        assert_eq!(err, DomainError::NotGroupMember);
    }

    #[test]
    fn validation_rejects_unknown_fields_coppa_violations_and_dangerous_urls() {
        let raw_with_claim = r#"{
            "format": "apresentforall-group-export",
            "schema_version": 1,
            "exported_at": "2026-12-01T00:00:00Z",
            "group": { "name": "Test", "description": "", "currency": "EUR" },
            "subgroups": [],
            "members": [{ "ref_id": "m1", "email": "a@example.com", "name": "A" }],
            "presents": [{
                "recipient": { "kind": "member", "ref_id": "m1" },
                "name": "Gift",
                "description": "Desc",
                "url": "https://example.com/item",
                "claimed_by": "u-bob"
            }]
        }"#;
        assert!(serde_json::from_str::<GroupExportDocument>(raw_with_claim).is_err());

        let coppa_bad = GroupExportDocument {
            format: GROUP_EXPORT_FORMAT.to_owned(),
            schema_version: GROUP_EXPORT_SCHEMA_VERSION,
            exported_at: Utc::now(),
            group: ExportedGroupMeta {
                name: "Test".to_owned(),
                description: String::new(),
                currency: "EUR".to_owned(),
            },
            subgroups: Vec::new(),
            members: Vec::new(),
            pending_members: Vec::new(),
            managed_persons: vec![ExportedManagedPerson {
                ref_id: "mp_1".to_owned(),
                name: "Kid".to_owned(),
                email: Some("kid@example.com".to_owned()),
                notes: String::new(),
                subgroup_ref: None,
                is_minor: true,
                parental_consent_attested: true,
            }],
            presents: Vec::new(),
        };
        assert!(matches!(
            validate_export_document(&coppa_bad),
            Err(DomainError::ValidationError(_))
        ));

        let xss_url = GroupExportDocument {
            format: GROUP_EXPORT_FORMAT.to_owned(),
            schema_version: GROUP_EXPORT_SCHEMA_VERSION,
            exported_at: Utc::now(),
            group: ExportedGroupMeta {
                name: "Test".to_owned(),
                description: String::new(),
                currency: "EUR".to_owned(),
            },
            subgroups: Vec::new(),
            members: vec![ExportedMember {
                ref_id: "mem_1".to_owned(),
                email: "a@example.com".to_owned(),
                name: "Alice".to_owned(),
                contact_email: None,
                subgroup_ref: None,
                is_admin: true,
            }],
            pending_members: Vec::new(),
            managed_persons: Vec::new(),
            presents: vec![ExportedPresent {
                recipient: ExportedRecipientRef::Member {
                    ref_id: "mem_1".to_owned(),
                },
                name: "Bad Link".to_owned(),
                description: "Desc".to_owned(),
                url: "javascript:alert(1)".to_owned(),
                image_url: None,
                price_cents: None,
            }],
        };
        assert!(matches!(
            validate_export_document(&xss_url),
            Err(DomainError::ValidationError(_))
        ));
    }

    #[test]
    fn merge_enforces_zero_oracle_subgroup_assignment_and_idempotent_dedup() {
        let now = Utc::now();
        let alice = test_user("u-alice", "alice@example.com", "Alice");
        let bob = test_user("u-bob", "bob@example.com", "Bob");

        let sg_alice = SubgroupId::new("sg-alice");
        let existing_group = Group {
            id: GroupId::new("g-1"),
            name: "Circle A".to_owned(),
            description: String::new(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("INVITE01"),
            created_by: alice.id.clone(),
            member_ids: vec![alice.id.clone(), bob.id.clone()],
            admin_ids: vec![alice.id.clone()],
            pending_members: Vec::new(),
            admin_reveal_own_claims: BTreeSet::new(),
            subgroups: vec![Subgroup {
                id: sg_alice.clone(),
                name: "Alice Family".to_owned(),
                description: String::new(),
                avatar_id: None,
                created_by: alice.id.clone(),
                created_at: now,
            }],
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::from([(alice.id.clone(), sg_alice.clone())]),
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: now,
        };

        // Case 1: Bob has NO claim on Alice Family shared gift; Case 2: Bob HAS a claim.
        // In BOTH cases, Alice importing Bob into Alice Family MUST produce the exact same
        // Surprise-Shield skip warning (zero oracle!).
        let shared_unclaimed = vec![Present {
            id: PresentId::new("p-shared"),
            group_id: existing_group.id.clone(),
            recipient_id: alice.id.clone(),
            recipient_target: Some(RecipientTarget::Subgroup(sg_alice.clone())),
            created_by: Some(alice.id.clone()),
            name: "Board Game".to_owned(),
            description: "Family night".to_owned(),
            url: "https://store.example.com/game".to_owned(),
            image_url: None,
            price_cents: Some(3500),
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        }];
        let mut shared_claimed = shared_unclaimed.clone();
        shared_claimed[0].claimed_by = Some(bob.id.clone());
        shared_claimed[0].claimed_at = Some(now);

        let doc = validate_export_document(&GroupExportDocument {
            format: GROUP_EXPORT_FORMAT.to_owned(),
            schema_version: GROUP_EXPORT_SCHEMA_VERSION,
            exported_at: now,
            group: ExportedGroupMeta {
                name: "Imported Name".to_owned(),
                description: String::new(),
                currency: "EUR".to_owned(),
            },
            subgroups: vec![ExportedSubgroup {
                ref_id: "sg_1".to_owned(),
                name: "Alice Family".to_owned(),
                description: String::new(),
            }],
            members: vec![ExportedMember {
                ref_id: "mem_bob".to_owned(),
                email: "bob@example.com".to_owned(),
                name: "Bob".to_owned(),
                contact_email: None,
                subgroup_ref: Some("sg_1".to_owned()),
                is_admin: true, // MUST NOT silently promote existing non-admin Bob!
            }],
            pending_members: Vec::new(),
            managed_persons: Vec::new(),
            presents: vec![ExportedPresent {
                recipient: ExportedRecipientRef::Subgroup {
                    ref_id: "sg_1".to_owned(),
                },
                name: "Board Game".to_owned(),
                description: "Family night".to_owned(),
                url: "https://store.example.com/game".to_owned(),
                image_url: None,
                price_cents: Some(3500),
            }],
        })
        .unwrap();

        let allowed = HashMap::from([
            ("alice@example.com".to_owned(), alice.clone()),
            ("bob@example.com".to_owned(), bob.clone()),
        ]);
        let counts = HashMap::new();

        let (f_sg1, f_mp1, f_pm1, f_pr1) = make_allocator();
        let alloc1 = ImportIdAllocator {
            next_subgroup_id: &f_sg1,
            next_managed_person_id: &f_mp1,
            next_pending_member_id: &f_pm1,
            next_present_id: &f_pr1,
        };
        let plan_unclaimed = plan_merge_import(
            &existing_group,
            &shared_unclaimed,
            &alice,
            &doc,
            MetadataUpdateMode::KeepExisting,
            &GroupMetadataOverrides::default(),
            UnregisteredMemberStrategy::PendingMember,
            &allowed,
            &counts,
            &alloc1,
            now,
        )
        .unwrap();

        let (f_sg2, f_mp2, f_pm2, f_pr2) = make_allocator();
        let alloc2 = ImportIdAllocator {
            next_subgroup_id: &f_sg2,
            next_managed_person_id: &f_mp2,
            next_pending_member_id: &f_pm2,
            next_present_id: &f_pr2,
        };
        let plan_claimed = plan_merge_import(
            &existing_group,
            &shared_claimed,
            &alice,
            &doc,
            MetadataUpdateMode::KeepExisting,
            &GroupMetadataOverrides::default(),
            UnregisteredMemberStrategy::PendingMember,
            &allowed,
            &counts,
            &alloc2,
            now,
        )
        .unwrap();

        assert_eq!(plan_unclaimed.summary, plan_claimed.summary);
        assert_eq!(plan_unclaimed.warnings, plan_claimed.warnings);
        assert_eq!(
            plan_claimed.warnings[0].code,
            ImportWarningCode::SubgroupAssignmentSkippedSurpriseShield
        );
        // Bob must NOT be assigned to Alice's subgroup, nor silently promoted to admin!
        assert!(!plan_claimed.group.member_subgroups.contains_key(&bob.id));
        assert!(!plan_claimed.group.is_admin(&bob.id));
        // Duplicate wish must be skipped idempotently
        assert_eq!(plan_claimed.summary.presents_skipped_duplicate, 1);
        assert_eq!(plan_claimed.summary.presents_created, 0);
        // KeepExisting preserved original circle name
        assert_eq!(plan_claimed.group.name, "Circle A");
    }

    #[test]
    fn wipe_requires_creator_and_confirmation_and_preserves_anti_lockout() {
        let now = Utc::now();
        let alice = test_user("u-alice", "alice@example.com", "Alice");
        let bob = test_user("u-bob", "bob@example.com", "Bob");

        let existing_group = Group {
            id: GroupId::new("g-1"),
            name: "Original Circle".to_owned(),
            description: "Old desc".to_owned(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("KEEPME12"),
            created_by: alice.id.clone(),
            member_ids: vec![alice.id.clone(), bob.id.clone()],
            admin_ids: vec![alice.id.clone(), bob.id.clone()], // Bob is co-admin, NOT creator
            pending_members: Vec::new(),
            admin_reveal_own_claims: BTreeSet::from([alice.id.clone()]),
            subgroups: Vec::new(),
            managed_persons: Vec::new(),
            member_subgroups: BTreeMap::new(),
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::from([(alice.id.clone(), AvatarId::new("avt-old-1"))]),
            created_at: now,
        };

        let doc = validate_export_document(&GroupExportDocument {
            format: GROUP_EXPORT_FORMAT.to_owned(),
            schema_version: GROUP_EXPORT_SCHEMA_VERSION,
            exported_at: now,
            group: ExportedGroupMeta {
                name: "Exported Name".to_owned(),
                description: "New desc".to_owned(),
                currency: "USD".to_owned(),
            },
            subgroups: Vec::new(),
            members: Vec::new(), // Intentionally empty — creator Alice MUST stay locked IN!
            pending_members: Vec::new(),
            managed_persons: Vec::new(),
            presents: Vec::new(),
        })
        .unwrap();

        let allowed = HashMap::from([("alice@example.com".to_owned(), alice.clone())]);
        let counts = HashMap::new();
        let (f_sg, f_mp, f_pm, f_pr) = make_allocator();
        let alloc = ImportIdAllocator {
            next_subgroup_id: &f_sg,
            next_managed_person_id: &f_mp,
            next_pending_member_id: &f_pm,
            next_present_id: &f_pr,
        };

        // Co-admin Bob MUST get Forbidden BEFORE confirmation check
        let err = plan_wipe_import(
            &existing_group,
            &[],
            &bob,
            &doc,
            MetadataUpdateMode::UseExported,
            &GroupMetadataOverrides::default(),
            UnregisteredMemberStrategy::PendingMember,
            Some("wrong"),
            false,
            &allowed,
            &counts,
            &alloc,
            now,
        )
        .unwrap_err();
        assert_eq!(err, DomainError::Forbidden);

        // Creator Alice with wrong confirmation fails validation
        let err = plan_wipe_import(
            &existing_group,
            &[],
            &alice,
            &doc,
            MetadataUpdateMode::UseExported,
            &GroupMetadataOverrides::default(),
            UnregisteredMemberStrategy::PendingMember,
            Some("Exported Name"), // wrong — must match current target name!
            false,
            &allowed,
            &counts,
            &alloc,
            now,
        )
        .unwrap_err();
        assert!(matches!(err, DomainError::ValidationError(_)));

        // Creator Alice with exact target name succeeds, keeps invite_code & creator membership,
        // clears admin_reveal_own_claims, and collects old avatars for deletion
        let planned = plan_wipe_import(
            &existing_group,
            &[],
            &alice,
            &doc,
            MetadataUpdateMode::UseExported,
            &GroupMetadataOverrides {
                name: Some("Custom Renamed".to_owned()),
                description: None,
                currency: None,
            },
            UnregisteredMemberStrategy::PendingMember,
            Some("Original Circle"),
            false,
            &allowed,
            &counts,
            &alloc,
            now,
        )
        .unwrap();

        assert_eq!(planned.group.id, existing_group.id);
        assert_eq!(planned.group.invite_code, InviteCode::new("KEEPME12"));
        assert_eq!(planned.group.name, "Custom Renamed");
        assert_eq!(planned.group.currency, "USD");
        assert!(planned.group.is_member(&alice.id));
        assert!(planned.group.is_admin(&alice.id));
        assert!(planned.group.admin_reveal_own_claims.is_empty());
        assert_eq!(planned.summary.wiped_members_removed, 1);
        assert_eq!(planned.old_group_avatars, vec![AvatarId::new("avt-old-1")]);
    }
}
