use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::application::ports::{
    BudgetRepository, Clock, ConsentRepository, GroupLock, GroupRepository, PresentRepository,
    SessionRepository, UserRepository,
};
use crate::domain::entities::{ConsentRecord, Group, Present, RecipientTarget, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::UserId;
use crate::domain::rules::{
    CONSENT_TTL_DAYS, POLICY_VERSION, is_consent_valid, is_present_recipient, project_for_buyer,
    project_for_recipient, resolve_consent, validate_locale,
};
use crate::domain::views::{
    AccountErasureSummaryView, ExportedGroupMembershipView, ExportedSessionMetadataView,
    GroupSummaryView, UserDataExportView,
};

/// Application service implementing GDPR Art. 15/20 portable export, Art. 17 right to erasure,
/// and ePrivacy / CCPA / CNIL / Global Privacy Control (`Sec-GPC`) consent audit persistence.
pub struct ComplianceService {
    users: Arc<dyn UserRepository>,
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    sessions: Arc<dyn SessionRepository>,
    consents: Arc<dyn ConsentRepository>,
    group_lock: Arc<dyn GroupLock>,
    clock: Arc<dyn Clock>,
}

impl ComplianceService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        users: Arc<dyn UserRepository>,
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        budgets: Arc<dyn BudgetRepository>,
        sessions: Arc<dyn SessionRepository>,
        consents: Arc<dyn ConsentRepository>,
        group_lock: Arc<dyn GroupLock>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            users,
            groups,
            presents,
            budgets,
            sessions,
            consents,
            group_lock,
            clock,
        }
    }

    /// Returns the authenticated user's current consent record if and only if it matches
    /// the active `POLICY_VERSION` and has not exceeded the 180-day CNIL TTL.
    pub async fn get_my_consent(
        &self,
        actor: &UserId,
    ) -> Result<Option<ConsentRecord>, DomainError> {
        let now = self.clock.now();
        let stored = self.consents.find_by_user(actor).await?;
        Ok(stored.filter(|record| is_consent_valid(record, now)))
    }

    /// Checks whether a consent record (e.g., decoded from a visitor cookie) is still valid
    /// against the active `POLICY_VERSION` and 180-day CNIL TTL.
    pub fn is_consent_current(&self, record: &ConsentRecord) -> bool {
        is_consent_valid(record, self.clock.now())
    }

    /// Prunes persisted consent records older than `CONSENT_TTL_DAYS` (180 days).
    pub async fn prune_expired_consents(&self) -> Result<usize, DomainError> {
        self.consents
            .prune_expired(self.clock.now(), CONSENT_TTL_DAYS)
            .await
    }

    /// Builds a normalized consent record for an unauthenticated visitor (stored in cookie only).
    pub fn build_visitor_consent(
        &self,
        req_preferences: bool,
        req_external_media: bool,
        locale: &str,
        gpc_active: bool,
        explicit_override: bool,
    ) -> ConsentRecord {
        let resolved = resolve_consent(
            req_preferences,
            req_external_media,
            gpc_active,
            explicit_override,
        );
        ConsentRecord {
            user_id: None,
            policy_version: POLICY_VERSION.to_owned(),
            essential: resolved.essential,
            preferences: resolved.preferences,
            external_media: resolved.external_media,
            gpc_honored: resolved.gpc_honored,
            locale: validate_locale(locale),
            recorded_at: self.clock.now(),
        }
    }

    /// Resolves and persists an authenticated user's consent audit record.
    pub async fn save_my_consent(
        &self,
        actor: &UserId,
        req_preferences: bool,
        req_external_media: bool,
        locale: &str,
        gpc_active: bool,
        explicit_override: bool,
    ) -> Result<ConsentRecord, DomainError> {
        let resolved = resolve_consent(
            req_preferences,
            req_external_media,
            gpc_active,
            explicit_override,
        );
        let record = ConsentRecord {
            user_id: Some(actor.clone()),
            policy_version: POLICY_VERSION.to_owned(),
            essential: resolved.essential,
            preferences: resolved.preferences,
            external_media: resolved.external_media,
            gpc_honored: resolved.gpc_honored,
            locale: validate_locale(locale),
            recorded_at: self.clock.now(),
        };
        self.consents.save(&record).await?;
        Ok(record)
    }

    /// Exports all personal data held for `actor` (GDPR Art. 15 & Art. 20).
    ///
    /// PRIVACY INVARIANT (GDPR Art. 15(4) Surprise Shield):
    /// Every wish where `is_present_recipient(present, actor, group)` (both personal wishes
    /// and own-subgroup shared wishes) is projected strictly via `project_for_recipient`,
    /// ensuring ZERO buyer, claim, or purchase state is ever disclosed to the recipient.
    ///
    /// SECURITY INVARIANT:
    /// `active_sessions` exposes only timestamps (`created_at`, `expires_at`) and NEVER
    /// leaks raw opaque `SessionId` bearer tokens.
    pub async fn export_my_data(
        &self,
        actor: &UserId,
    ) -> Result<UserDataExportView, DomainError> {
        let now = self.clock.now();
        let profile = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;
        let consent = self.consents.find_by_user(actor).await?;

        let mut groups = self.groups.list_for_user(actor).await?;
        groups.sort_by_key(|g| std::cmp::Reverse(g.created_at));

        let group_summaries = groups
            .iter()
            .map(|g| GroupSummaryView {
                id: g.id.clone(),
                name: g.name.clone(),
                description: g.description.clone(),
                currency: g.currency.clone(),
                invite_code: g.invite_code.clone(),
                created_by: g.created_by.clone(),
                member_count: g.member_ids.len(),
                subgroup_count: g.subgroups.len(),
                managed_person_count: g.managed_persons.len(),
                created_at: g.created_at,
            })
            .collect();

        let group_memberships = groups
            .iter()
            .map(|g| {
                let my_subgroup_id = g.member_subgroups.get(actor).cloned();
                let my_subgroup_name = my_subgroup_id
                    .as_ref()
                    .and_then(|sg_id| g.find_subgroup(sg_id))
                    .map(|sg| sg.name.clone());
                ExportedGroupMembershipView {
                    group_id: g.id.clone(),
                    group_name: g.name.clone(),
                    currency: g.currency.clone(),
                    my_contact_email: g.member_contact_emails.get(actor).cloned(),
                    my_subgroup_id,
                    my_subgroup_name,
                    is_creator: &g.created_by == actor,
                }
            })
            .collect();

        let active_sessions = self
            .sessions
            .list_by_user(actor)
            .await?
            .into_iter()
            .filter(|s| !s.is_expired(now))
            .map(|s| ExportedSessionMetadataView {
                created_at: s.created_at,
                expires_at: s.expires_at,
            })
            .collect();

        let mut my_wishes = Vec::new();
        let mut my_buying_commitments = Vec::new();
        let mut managed_persons_created_by_me = Vec::new();

        for group in &groups {
            let users = self.users.find_many_by_ids(&group.member_ids).await?;
            let users_map: HashMap<UserId, User> =
                users.into_iter().map(|u| (u.id.clone(), u)).collect();

            for mp in &group.managed_persons {
                if &mp.created_by == actor {
                    managed_persons_created_by_me.push(mp.clone());
                }
            }

            let group_presents = self.presents.list_by_group(&group.id).await?;
            for present in &group_presents {
                if is_present_recipient(present, actor, group) {
                    let target_name = resolve_target_name(present, group, &users_map);
                    my_wishes.push(project_for_recipient(present, actor, group, target_name)?);
                } else if present.claimed_by.as_ref() == Some(actor) {
                    let target_name = resolve_target_name(present, group, &users_map);
                    let recipient_avatar = match present.effective_target() {
                        RecipientTarget::AccountUser(uid) => {
                            users_map.get(&uid).and_then(|u| u.avatar_url.clone())
                        }
                        RecipientTarget::ManagedPerson(_) | RecipientTarget::Subgroup(_) => None,
                    };
                    my_buying_commitments.push(project_for_buyer(
                        present,
                        actor,
                        group,
                        target_name,
                        recipient_avatar,
                    )?);
                }
            }
        }

        my_wishes.sort_by_key(|p| std::cmp::Reverse(p.created_at));
        my_buying_commitments.sort_by_key(|p| std::cmp::Reverse(p.claimed_at));
        managed_persons_created_by_me.sort_by_key(|mp| std::cmp::Reverse(mp.created_at));

        let my_private_budgets = self.budgets.list_by_user(actor).await?;

        Ok(UserDataExportView {
            exported_at: now,
            policy_version: POLICY_VERSION.to_owned(),
            profile,
            consent,
            groups: group_summaries,
            group_memberships,
            active_sessions,
            my_wishes,
            my_buying_commitments,
            my_private_budgets,
            managed_persons_created_by_me,
        })
    }

    /// Permanently erases `actor`'s account and personal data (GDPR Art. 17 right to erasure).
    ///
    /// Ordering guarantees race safety and zero orphaned data:
    /// 1. Revokes ALL active sessions FIRST so concurrent tabs/devices cannot mutate state
    ///    mid-erasure.
    /// 2. Under per-group `GroupLock`, for each group `actor` belongs to:
    ///    - Releases active claims held by `actor` (without modifying `updated_at`).
    ///    - Deletes all `AccountUser(actor)` presents.
    ///    - If `actor` is the LAST member, garbage-collects the orphaned empty group completely
    ///      (deleting all remaining presents, budgets, and the group file).
    ///    - If other members remain, scrubs `created_by` on surviving presents, removes `actor`
    ///      from `member_ids`/`member_subgroups`/`member_contact_emails`, and transfers
    ///      `created_by` ownership on the group/subgroups/managed_persons to the first remaining
    ///      member so zero erased `UserId` persists on disk.
    /// 3. Deletes `actor`'s remaining private budgets, consent record, and user profile file.
    pub async fn erase_my_account(
        &self,
        actor: &UserId,
    ) -> Result<AccountErasureSummaryView, DomainError> {
        // Step 1: Revoke ALL active sessions FIRST to block concurrent requests mid-erasure.
        let deleted_sessions = self.sessions.delete_by_user(actor).await?;

        let groups = self.groups.list_for_user(actor).await?;

        let mut released_claims = 0usize;
        let mut deleted_presents = 0usize;
        let mut removed_from_groups = 0usize;
        let mut deleted_budgets = 0usize;

        // Step 2: Clean up every group under its exclusive per-group lock.
        for group in &groups {
            let _group_guard = self.group_lock.lock(&group.id).await;

            let Some(fresh_group) = self.groups.find_by_id(&group.id).await? else {
                continue;
            };

            released_claims += self
                .presents
                .release_claims_by_user(&group.id, actor)
                .await?;
            deleted_presents += self
                .presents
                .delete_by_target(&group.id, &RecipientTarget::AccountUser(actor.clone()))
                .await?;

            let has_other_members = fresh_group.member_ids.iter().any(|id| id != actor);

            if !has_other_members {
                // Last member leaving: garbage-collect the entire orphaned empty group so zero
                // orphaned managed minors, presents, budgets, or empty group files remain.
                deleted_presents += self.presents.delete_by_group(&group.id).await?;
                deleted_budgets += self.budgets.delete_by_group(&group.id).await?;
                self.groups.delete(&group.id).await?;
                if fresh_group.is_member(actor) {
                    removed_from_groups += 1;
                }
            } else {
                // Other members remain: scrub erased creator references on surviving presents
                // and transfer organizer / creator metadata to the first remaining member.
                self.presents
                    .scrub_creator_in_group(&group.id, actor)
                    .await?;

                let actor_id = actor.clone();
                let was_removed = Arc::new(AtomicBool::new(false));
                let was_removed_inner = was_removed.clone();
                match self
                    .groups
                    .mutate_group(
                        &group.id,
                        Box::new(move |g| {
                            if g.is_member(&actor_id) {
                                g.member_ids.retain(|id| id != &actor_id);
                                g.member_subgroups.remove(&actor_id);
                                g.member_contact_emails.remove(&actor_id);
                                was_removed_inner.store(true, Ordering::Relaxed);
                            }
                            if let Some(new_organizer) = g.member_ids.first().cloned() {
                                if g.created_by == actor_id {
                                    g.created_by = new_organizer.clone();
                                }
                                for sg in &mut g.subgroups {
                                    if sg.created_by == actor_id {
                                        sg.created_by = new_organizer.clone();
                                    }
                                }
                                for mp in &mut g.managed_persons {
                                    if mp.created_by == actor_id {
                                        mp.created_by = new_organizer.clone();
                                    }
                                }
                            }
                            Ok(())
                        }),
                    )
                    .await
                {
                    Ok(_) => {
                        if was_removed.load(Ordering::Relaxed) {
                            removed_from_groups += 1;
                        }
                    }
                    Err(DomainError::NotFound) => {}
                    Err(err) => return Err(err),
                }
            }
        }

        // Step 3: Delete any remaining user-owned personal records.
        deleted_budgets += self.budgets.delete_by_user(actor).await?;
        let deleted_consents = self.consents.delete_by_user(actor).await?;
        self.users.delete(actor).await?;

        Ok(AccountErasureSummaryView {
            released_claims,
            deleted_presents,
            removed_from_groups,
            deleted_budgets,
            deleted_sessions,
            deleted_consents,
        })
    }
}

fn resolve_target_name(
    present: &Present,
    group: &Group,
    users_map: &HashMap<UserId, User>,
) -> String {
    match present.effective_target() {
        RecipientTarget::AccountUser(uid) => users_map
            .get(&uid)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
        RecipientTarget::ManagedPerson(mp_id) => group
            .find_managed_person(&mp_id)
            .map(|mp| mp.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
        RecipientTarget::Subgroup(sg_id) => group
            .find_subgroup(&sg_id)
            .map(|sg| sg.name.clone())
            .unwrap_or_else(|| "Unknown".to_owned()),
    }
}
