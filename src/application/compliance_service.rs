use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use zeroize::Zeroizing;

use crate::application::mail_service::MailService;
use crate::application::ports::{
    AvatarRepository, BudgetRepository, Clock, ConsentRepository, GroupLock, GroupRepository,
    MailActivityRepository, MailPreferencesRepository, PqExportPermit, PresentRepository,
    SessionRepository, UserRepository,
};
use crate::config::LegalConfig;
use crate::domain::entities::{
    ConsentRecord, Group, MailPreferences, Present, RecipientTarget, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{AvatarId, UserId};
use crate::domain::rules::{
    CONSENT_TTL_DAYS, GroupErasureOutcome, SUPPORTED_LOCALES, apply_erase_user_from_group,
    build_managed_person_view, build_subgroup_view, is_present_recipient, normalize_locale,
    parse_accept_language, project_for_buyer, project_for_recipient, resolve_consent_update,
    resolve_target_avatar_url, validate_account_erasure_confirmation,
};
use crate::domain::views::{
    AccountErasureResultView, ConsentStatusView, CookieDisclosureView, DsarExportView,
    DsarGroupMembershipView, DsarManagedPersonView, DsarProfileView, DsarSubgroupView,
    ExportedSessionView, LegalNoticeView,
};

/// Maximum encrypted GDPR exports per user inside `PQ_EXPORT_RATE_WINDOW_SECS` (5 per 5 minutes).
const PQ_EXPORT_MAX_PER_USER_WINDOW: usize = 5;
const PQ_EXPORT_RATE_WINDOW_SECS: i64 = 5 * 60;
/// Hard cap on tracked per-user rate-limit buckets to prevent unbounded memory growth.
const MAX_TRACKED_EXPORT_RATE_LIMIT_USERS: usize = 10_000;

pub fn user_consent_subject_key(user_id: &UserId) -> String {
    format!("user:{}", user_id.as_str())
}

pub fn anon_consent_subject_key(consent_id: &str) -> String {
    format!("anon:{consent_id}")
}

/// Application service orchestrating multi-country regulatory compliance workflows:
/// - Legal Notice & Impressum / Sub-processor disclosures (DDG / LSSI-CE / LCEN / GDPR Art. 13)
/// - ePrivacy / CNIL 180-day consent management with CCPA/CPRA `Sec-GPC: 1` enforcement
/// - GDPR Art. 15/20 portable DSAR export with Art. 15(4) Surprise Shield blindness
/// - GDPR Art. 17 right to erasure with session-first revocation, claim release, creator transfer,
///   empty-group garbage collection, and avatar disk wipe under `GroupLock`
pub struct ComplianceService {
    users: Arc<dyn UserRepository>,
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    sessions: Arc<dyn SessionRepository>,
    consents: Arc<dyn ConsentRepository>,
    mail_prefs: Arc<dyn MailPreferencesRepository>,
    mail_activity: Arc<dyn MailActivityRepository>,
    mail: Option<Arc<MailService>>,
    group_lock: Arc<dyn GroupLock>,
    clock: Arc<dyn Clock>,
    legal: LegalConfig,
    hosting_region: Option<String>,
    mail_subprocessor_enabled: bool,
    mail_subprocessor_name: Option<String>,
    mail_retention_max_entries: usize,
    avatars: Option<Arc<dyn AvatarRepository>>,
    storage_cipher: Option<Arc<dyn crate::application::ports::StorageCipher>>,
    pq_export_sealer: Option<Arc<dyn crate::application::ports::PqExportSealer>>,
    pq_export_rate_buckets: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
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
        mail_prefs: Arc<dyn MailPreferencesRepository>,
        mail_activity: Arc<dyn MailActivityRepository>,
        group_lock: Arc<dyn GroupLock>,
        clock: Arc<dyn Clock>,
        legal: LegalConfig,
        hosting_region: Option<String>,
        mail_subprocessor_enabled: bool,
        mail_subprocessor_name: Option<String>,
        mail_retention_max_entries: usize,
    ) -> Self {
        Self {
            users,
            groups,
            presents,
            budgets,
            sessions,
            consents,
            mail_prefs,
            mail_activity,
            mail: None,
            group_lock,
            clock,
            legal,
            hosting_region,
            mail_subprocessor_enabled,
            mail_subprocessor_name,
            mail_retention_max_entries,
            avatars: None,
            storage_cipher: None,
            pq_export_sealer: None,
            pq_export_rate_buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_mail_service(mut self, mail: Arc<MailService>) -> Self {
        self.mail = Some(mail);
        self
    }

    pub fn with_avatar_repo(mut self, avatars: Arc<dyn AvatarRepository>) -> Self {
        self.avatars = Some(avatars);
        self
    }

    pub fn with_storage_cipher(
        mut self,
        cipher: Arc<dyn crate::application::ports::StorageCipher>,
    ) -> Self {
        self.storage_cipher = Some(cipher);
        self
    }

    pub fn with_pq_export_sealer(
        mut self,
        sealer: Arc<dyn crate::application::ports::PqExportSealer>,
    ) -> Self {
        self.pq_export_sealer = Some(sealer);
        self
    }

    /// Returns strictly non-secret public post-quantum cryptographic posture metadata.
    pub fn get_pqc_posture(&self) -> crate::domain::pqc::PqCryptoPostureView {
        self.storage_cipher
            .as_ref()
            .map(|c| c.posture())
            .unwrap_or_else(crate::domain::pqc::PqCryptoPostureView::disabled)
    }

    /// Validates sealing credentials, enforces both the server-wide concurrency permit AND the
    /// bounded per-user sliding-window rate limit BEFORE running DSAR disk I/O, and returns
    /// `(permit, DsarExportView)` with GDPR Art. 15(4) Surprise Shield blindness strictly enforced.
    pub async fn prepare_encrypted_export(
        &self,
        user_id: &UserId,
        params: &crate::domain::pqc::PqExportSealParams,
    ) -> Result<(PqExportPermit, DsarExportView), DomainError> {
        let sealer = self.pq_export_sealer.as_ref().ok_or_else(|| {
            DomainError::StorageError("post-quantum export sealer is not configured".to_owned())
        })?;
        match params {
            crate::domain::pqc::PqExportSealParams::Passphrase(p) => {
                crate::domain::pqc::validate_export_passphrase(p)?;
            }
            crate::domain::pqc::PqExportSealParams::RecipientPublicKey(pk) => {
                crate::domain::pqc::validate_xwing_public_key_len(pk)?;
            }
        }
        // Fail fast before doing any DSAR filesystem reads when Argon2id capacity is saturated.
        let permit = sealer.try_acquire_slot()?;
        self.check_and_record_pq_export_rate_limit(user_id)?;

        // Strictly reuse `export_my_data` to guarantee GDPR Art. 15(4) Surprise Shield blindness!
        let export_view = self.export_my_data(user_id).await?;
        Ok((permit, export_view))
    }

    /// Seals already-serialized canonical DSAR JSON bytes under the acquired concurrency permit.
    pub async fn seal_prepared_export(
        &self,
        permit: PqExportPermit,
        plaintext_json: Zeroizing<Vec<u8>>,
        exported_at: DateTime<Utc>,
        params: crate::domain::pqc::PqExportSealParams,
    ) -> Result<crate::domain::pqc::PqEncryptedExportBundleView, DomainError> {
        let sealer = self.pq_export_sealer.as_ref().ok_or_else(|| {
            DomainError::StorageError("post-quantum export sealer is not configured".to_owned())
        })?;
        sealer
            .seal_dsar_export(permit, plaintext_json, exported_at, params)
            .await
    }

    fn check_and_record_pq_export_rate_limit(&self, user_id: &UserId) -> Result<(), DomainError> {
        let now = self.clock.now();
        let cutoff = now - Duration::seconds(PQ_EXPORT_RATE_WINDOW_SECS);
        let mut buckets = self
            .pq_export_rate_buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        // Evict stale entries opportunistically to keep memory strictly bounded.
        if buckets.len() >= MAX_TRACKED_EXPORT_RATE_LIMIT_USERS {
            buckets.retain(|_, q| {
                while q.front().is_some_and(|t| *t < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if buckets.len() >= MAX_TRACKED_EXPORT_RATE_LIMIT_USERS
                && !buckets.contains_key(user_id)
                && let Some(evict_key) = buckets
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
            {
                buckets.remove(&evict_key);
            }
        }

        let history = buckets.entry(user_id.clone()).or_default();
        while history.front().is_some_and(|t| *t < cutoff) {
            history.pop_front();
        }
        if history.len() >= PQ_EXPORT_MAX_PER_USER_WINDOW {
            return Err(DomainError::RateLimited(
                "Too many encrypted export requests. Please wait a few minutes and try again."
                    .to_owned(),
            ));
        }
        history.push_back(now);
        Ok(())
    }

    pub fn get_legal_notice(
        &self,
        accept_language: Option<&str>,
        explicit_locale: Option<&str>,
    ) -> LegalNoticeView {
        let locale = match explicit_locale.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => normalize_locale(Some(raw)),
            None => parse_accept_language(accept_language),
        };

        LegalNoticeView {
            locale,
            supported_locales: SUPPORTED_LOCALES.iter().map(|s| (*s).to_owned()).collect(),
            operator_name: self.legal.operator_name.clone(),
            operator_address: self.legal.operator_address.clone(),
            contact_email: self.legal.contact_email.clone(),
            dpo_email: self.legal.dpo_email.clone(),
            register_info: self.legal.register_info.clone(),
            vat_id: self.legal.vat_id.clone(),
            jurisdiction: self.legal.jurisdiction.clone(),
            privacy_policy_version: self.legal.privacy_policy_version.clone(),
            operator_configured: self.legal.is_configured(),
            hosting_region: self.hosting_region.clone(),
            mail_subprocessor_enabled: self.mail_subprocessor_enabled,
            mail_subprocessor_name: self.mail_subprocessor_name.clone(),
            mail_retention_max_entries: self.mail_retention_max_entries,
            consent_ttl_days: CONSENT_TTL_DAYS,
            cookies: vec![
                CookieDisclosureView {
                    name: "apfa_session".to_owned(),
                    category: "essential".to_owned(),
                    purpose: "Maintains your authenticated login session.".to_owned(),
                    retention: "14 days".to_owned(),
                    http_only: true,
                    same_site: "Lax".to_owned(),
                },
                CookieDisclosureView {
                    name: "apfa_oauth_state".to_owned(),
                    category: "essential".to_owned(),
                    purpose: "Protects Google OAuth 2.0 PKCE login against CSRF attacks."
                        .to_owned(),
                    retention: "10 minutes".to_owned(),
                    http_only: true,
                    same_site: "Lax".to_owned(),
                },
                CookieDisclosureView {
                    name: "apfa_consent_id".to_owned(),
                    category: "essential".to_owned(),
                    purpose: "Links an anonymous visitor to their server-stored privacy and cookie consent record."
                        .to_owned(),
                    retention: format!("{CONSENT_TTL_DAYS} days"),
                    http_only: true,
                    same_site: "Lax".to_owned(),
                },
            ],
            pqc: self.get_pqc_posture(),
        }
    }

    /// Reads the effective consent status for `subject_key` (with optional fallback key, e.g.
    /// anonymous visitor cookie when an authenticated user has not yet saved an account-level choice).
    ///
    /// Missing, expired (> 180 days), or outdated-policy records default strictly to DENY
    /// (`has_choice: false, preferences: false, external_media: false`).
    /// When `gpc_signal` (`Sec-GPC: 1`) is true, non-essential toggles are ALWAYS suppressed.
    pub async fn get_consent(
        &self,
        primary_subject_key: Option<&str>,
        fallback_subject_key: Option<&str>,
        gpc_signal: bool,
        accept_language: Option<&str>,
    ) -> Result<ConsentStatusView, DomainError> {
        let now = self.clock.now();
        let fallback_locale = parse_accept_language(accept_language);

        let mut loaded: Option<ConsentRecord> = None;
        if let Some(key) = primary_subject_key {
            loaded = self.consents.find(key).await?;
        }
        if loaded.is_none()
            && let Some(fallback_key) = fallback_subject_key
        {
            loaded = self.consents.find(fallback_key).await?;
        }

        let valid_record = loaded.filter(|rec| {
            !rec.is_expired(now) && rec.policy_version == self.legal.privacy_policy_version
        });

        match valid_record {
            Some(record) => {
                let (preferences, external_media, gpc_applied) = if gpc_signal {
                    (false, false, true)
                } else {
                    (
                        record.effective_allows_preferences(now),
                        record.effective_allows_external_media(now),
                        record.gpc_applied,
                    )
                };

                Ok(ConsentStatusView {
                    has_choice: true,
                    necessary: true,
                    preferences,
                    external_media,
                    gpc_signal_detected: gpc_signal,
                    gpc_applied,
                    locale: record.locale,
                    policy_version: record.policy_version,
                    updated_at: Some(record.updated_at),
                    expires_at: Some(record.expires_at),
                    ttl_days: CONSENT_TTL_DAYS,
                })
            }
            None => Ok(ConsentStatusView {
                has_choice: false,
                necessary: true,
                preferences: false,
                external_media: false,
                gpc_signal_detected: gpc_signal,
                gpc_applied: gpc_signal,
                locale: fallback_locale,
                policy_version: self.legal.privacy_policy_version.clone(),
                updated_at: None,
                expires_at: None,
                ttl_days: CONSENT_TTL_DAYS,
            }),
        }
    }

    /// Saves a consent choice under `subject_key` with CNIL 180-day TTL and unconditional
    /// `Sec-GPC: 1` suppression of non-essential categories.
    pub async fn save_consent(
        &self,
        subject_key: &str,
        requested_preferences: bool,
        requested_external_media: bool,
        requested_locale: Option<&str>,
        accept_language: Option<&str>,
        gpc_signal: bool,
    ) -> Result<ConsentStatusView, DomainError> {
        let (preferences, external_media, gpc_applied) = resolve_consent_update(
            requested_preferences,
            requested_external_media,
            gpc_signal,
        );
        let locale = match requested_locale.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => normalize_locale(Some(raw)),
            None => parse_accept_language(accept_language),
        };
        let now = self.clock.now();
        let expires_at = now + Duration::days(CONSENT_TTL_DAYS);

        let record = ConsentRecord {
            subject_key: subject_key.to_owned(),
            necessary: true,
            preferences,
            external_media,
            gpc_applied,
            locale: locale.clone(),
            policy_version: self.legal.privacy_policy_version.clone(),
            updated_at: now,
            expires_at,
        };
        self.consents.save(&record).await?;

        Ok(ConsentStatusView {
            has_choice: true,
            necessary: true,
            preferences,
            external_media,
            gpc_signal_detected: gpc_signal,
            gpc_applied,
            locale,
            policy_version: record.policy_version,
            updated_at: Some(now),
            expires_at: Some(expires_at),
            ttl_days: CONSENT_TTL_DAYS,
        })
    }

    /// Returns `true` if a persisted consent record currently exists for `subject_key`.
    pub async fn consent_exists(&self, subject_key: &str) -> Result<bool, DomainError> {
        Ok(self.consents.find(subject_key).await?.is_some())
    }

    /// Deletes a persisted consent record by `subject_key`, returning `true` if a file existed.
    pub async fn delete_consent(&self, subject_key: &str) -> Result<bool, DomainError> {
        self.consents.delete(subject_key).await
    }

    /// Prunes all expired consent audit files (`now >= expires_at`).
    pub async fn prune_expired_consents(&self) -> Result<usize, DomainError> {
        self.consents.prune_expired(self.clock.now()).await
    }

    /// Builds a complete GDPR Art. 15 / Art. 20 portable data export for `actor`.
    ///
    /// CRITICAL PRIVACY INVARIANT (GDPR Art. 15(4) — rights and freedoms of others):
    /// Every wish in `my_wishes` (both personal AND subgroup wishes) is projected strictly via
    /// blind `project_for_recipient(...)`, guaranteeing ZERO `claimed_by_id`, `claimed_by_name`,
    /// or `purchased` fields EVEN IF `actor` had `admin_reveal_own_claims` enabled!
    pub async fn export_my_data(&self, actor: &UserId) -> Result<DsarExportView, DomainError> {
        let user = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;
        let now = self.clock.now();

        let custom_avatar_meta = match (&self.avatars, &user.custom_avatar_id) {
            (Some(avatars), Some(aid)) => avatars.metadata(aid).await?,
            _ => None,
        };
        let effective_avatar_url = user.effective_avatar_url();
        let custom_avatar_url = user.custom_avatar_id.as_ref().map(AvatarId::public_url);

        let profile = DsarProfileView {
            id: user.id.clone(),
            google_sub: user.google_sub,
            email: user.email,
            name: user.name,
            avatar_url: effective_avatar_url,
            oauth_avatar_url: user.avatar_url,
            custom_avatar_id: user.custom_avatar_id,
            custom_avatar_url,
            custom_avatar_content_type: custom_avatar_meta
                .as_ref()
                .map(|m| m.format.mime_type().to_owned()),
            custom_avatar_size_bytes: custom_avatar_meta.as_ref().map(|m| m.size_bytes),
            created_at: user.created_at,
            updated_at: user.updated_at,
        };

        let consent = self.consents.find(&user_consent_subject_key(actor)).await?;
        let active_sessions = self
            .sessions
            .list_active_for_user(actor, now)
            .await?
            .into_iter()
            .map(|s| ExportedSessionView {
                created_at: s.created_at,
                expires_at: s.expires_at,
            })
            .collect();
        let mail_preferences = self
            .mail_prefs
            .find(actor)
            .await?
            .unwrap_or_else(|| MailPreferences::default_for(actor.clone(), now));
        let mail_activity = self
            .mail_activity
            .list_for_user(actor, self.mail_retention_max_entries)
            .await?;

        let mut user_groups = self.groups.list_for_user(actor).await?;
        user_groups.sort_by_key(|g| std::cmp::Reverse(g.created_at));

        let mut groups = Vec::with_capacity(user_groups.len());
        let mut my_wishes = Vec::new();
        let mut my_claims = Vec::new();
        let mut created_managed_persons = Vec::new();
        let mut created_subgroups = Vec::new();

        // Keep only one circle's unfiltered wishes in memory. Recheck
        // membership and read the wishes under the same lock so an import
        // or removal cannot mix different versions of the circle.
        for candidate in user_groups {
            let (group, group_presents) = {
                let _guard = self.group_lock.read_lock(&candidate.id).await;
                let Some(group) = self.groups.find_by_id(&candidate.id).await? else {
                    continue;
                };
                if !group.is_member(actor) {
                    continue;
                }
                let presents = self.presents.list_by_group(&group.id).await?;
                (group, presents)
            };
            let group = &group;
            let subgroup_id = group.user_subgroup_id(actor).cloned();
            let subgroup_name = subgroup_id
                .as_ref()
                .and_then(|sg_id| group.find_subgroup(sg_id))
                .map(|sg| sg.name.clone());

            let group_avatar_id = group.member_group_avatar_id(actor).cloned();
            let group_avatar_meta = match (&self.avatars, &group_avatar_id) {
                (Some(avatars), Some(aid)) => avatars.metadata(aid).await?,
                _ => None,
            };
            let group_avatar_url = group_avatar_id.as_ref().map(AvatarId::public_url);

            groups.push(DsarGroupMembershipView {
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                currency: group.currency.clone(),
                is_creator: group.is_creator(actor),
                is_admin: group.is_admin(actor),
                reveal_own_claims: group.can_reveal_own_claims(actor),
                subgroup_id,
                subgroup_name,
                contact_email: group.member_contact_emails.get(actor).cloned(),
                group_avatar_id,
                group_avatar_url,
                group_avatar_content_type: group_avatar_meta
                    .as_ref()
                    .map(|m| m.format.mime_type().to_owned()),
                group_avatar_size_bytes: group_avatar_meta.as_ref().map(|m| m.size_bytes),
                group_created_at: group.created_at,
            });

            for mp in &group.managed_persons {
                if mp.created_by == *actor {
                    created_managed_persons.push(DsarManagedPersonView {
                        group_id: group.id.clone(),
                        group_name: group.name.clone(),
                        person: build_managed_person_view(mp, group),
                    });
                }
            }

            for sg in &group.subgroups {
                if sg.created_by == *actor {
                    created_subgroups.push(DsarSubgroupView {
                        group_id: group.id.clone(),
                        group_name: group.name.clone(),
                        subgroup: build_subgroup_view(sg, group),
                    });
                }
            }

            let members = self.users.find_many_by_ids(&group.member_ids).await?;
            let users_map: HashMap<UserId, User> =
                members.into_iter().map(|u| (u.id.clone(), u)).collect();

            for present in &group_presents {
                if is_present_recipient(present, actor, group) {
                    let target_name = resolve_target_name(present, group, &users_map);
                    // STRICT GDPR Art. 15(4) Surprise Shield: ALWAYS use blind `project_for_recipient`
                    // (never `project_for_recipient_wishlist`), even if actor is an unhidden admin!
                    my_wishes.push(project_for_recipient(present, actor, group, target_name)?);
                } else if present.is_buyer(actor) {
                    // Include the actor's share without exporting the other buyers' identities.
                    let target_name = resolve_target_name(present, group, &users_map);
                    let recipient_avatar = resolve_target_avatar_url(present, group, &users_map);
                    my_claims.push(project_for_buyer(
                        present,
                        actor,
                        group,
                        target_name,
                        recipient_avatar,
                        None,
                    )?);
                }
            }
        }

        my_wishes.sort_by_key(|p| std::cmp::Reverse(p.created_at));
        my_claims.sort_by_key(|p| std::cmp::Reverse(p.claimed_at));
        created_managed_persons.sort_by_key(|mp| std::cmp::Reverse(mp.person.created_at));
        created_subgroups.sort_by_key(|sg| std::cmp::Reverse(sg.subgroup.created_at));

        let my_budgets = self.budgets.list_by_user(actor).await?;

        Ok(DsarExportView {
            exported_at: now,
            policy_version: self.legal.privacy_policy_version.clone(),
            profile,
            consent,
            active_sessions,
            mail_preferences,
            mail_activity,
            groups,
            my_wishes,
            my_claims,
            my_budgets,
            created_managed_persons,
            created_subgroups,
        })
    }

    /// Permanently erases `actor`'s account and all personal data (GDPR Art. 17 right to erasure).
    ///
    /// Ordering invariants:
    /// 1. Validates exact confirmation `"DELETE MY ACCOUNT"` BEFORE mutating any state.
    /// 2. Revokes ALL active sessions for `actor` FIRST so concurrent tabs/devices are immediately
    ///    logged out and cannot mutate state mid-erasure.
    /// 3. Under per-group `GroupLock`, for every group where `actor` is a member, has a group avatar,
    ///    or is a pending invitee:
    ///    - Releases active claims held by `actor` (preserving `updated_at`).
    ///    - Deletes all `AccountUser(actor)` presents.
    ///    - Applies `apply_erase_user_from_group`:
    ///      - If empty, discards pending mail, deletes remaining presents, budgets and all
    ///        group-owned avatars, then deletes the empty group.
    ///      - If other members remain, scrubs `created_by` on surviving presents to `new_creator`
    ///        (preferring a remaining co-admin), commits the group mutation atomically, and wipes
    ///        any erased member/pending avatars for `actor` on disk.
    /// 4. Deletes pending notifications, remaining private budgets, mail preferences, mail
    ///    activity, consent records, custom user avatar file, and finally `users/<actor>.json`.
    pub async fn erase_my_account(
        &self,
        actor: &UserId,
        confirm: &str,
        anon_consent_subject: Option<&str>,
    ) -> Result<AccountErasureResultView, DomainError> {
        validate_account_erasure_confirmation(confirm)?;

        let user = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        // Step 1: Invalidate ALL sessions FIRST to block concurrent requests mid-erasure.
        let sessions_revoked = self.sessions.delete_all_for_user(actor).await?;

        let trimmed_email = user.email.trim();
        let all_groups = self.groups.list_all().await?;
        let candidate_groups: Vec<Group> = all_groups
            .into_iter()
            .filter(|g| {
                g.is_member(actor)
                    || g.member_avatars.contains_key(actor)
                    || (!trimmed_email.is_empty()
                        && g.pending_members
                            .iter()
                            .any(|pm| pm.email.eq_ignore_ascii_case(trimmed_email)))
            })
            .collect();

        let mut claims_released = 0usize;
        let mut presents_deleted = 0usize;
        let mut groups_left = 0usize;
        let mut groups_deleted = 0usize;
        let mut budgets_deleted = 0usize;
        let mut avatars_deleted = 0usize;

        // Step 2: Clean up every affected group under its exclusive GroupLock.
        for candidate in &candidate_groups {
            let _group_guard = self.group_lock.lock(&candidate.id).await;

            let Some(fresh_group) = self.groups.find_by_id(&candidate.id).await? else {
                continue;
            };

            let was_member = fresh_group.is_member(actor);
            if was_member {
                claims_released += self
                    .presents
                    .release_claims_by_user(&candidate.id, actor)
                    .await?;
                presents_deleted += self
                    .presents
                    .delete_by_target(&candidate.id, &RecipientTarget::AccountUser(actor.clone()))
                    .await?;
            }

            let mut preview = fresh_group.clone();
            match apply_erase_user_from_group(&mut preview, actor, &user.email) {
                GroupErasureOutcome::DeletedEmptyGroup => {
                    if let Some(mail) = &self.mail {
                        mail.discard_group(&candidate.id).await?;
                    }
                    presents_deleted += self.presents.delete_by_group(&candidate.id).await?;
                    budgets_deleted += self.budgets.delete_by_group(&candidate.id).await?;
                    if let Some(ref avatars) = self.avatars {
                        let group_avatar_ids = fresh_group.all_group_avatar_ids();
                        avatars_deleted += avatars.delete_many(&group_avatar_ids).await?;
                    }
                    self.groups.delete(&candidate.id).await?;
                    groups_deleted += 1;
                }
                GroupErasureOutcome::RetainedWithTransfer { new_creator, .. } => {
                    self.presents
                        .scrub_creator_in_group(&candidate.id, actor, &new_creator)
                        .await?;

                    let actor_id = actor.clone();
                    let actor_email = user.email.clone();
                    let erased_group_avatars: Arc<std::sync::Mutex<Vec<AvatarId>>> =
                        Arc::new(std::sync::Mutex::new(Vec::new()));
                    let erased_capture = Arc::clone(&erased_group_avatars);
                    match self
                        .groups
                        .mutate_group(
                            &candidate.id,
                            Box::new(move |g| {
                                if let GroupErasureOutcome::RetainedWithTransfer {
                                    removed_avatar_ids,
                                    ..
                                } = apply_erase_user_from_group(g, &actor_id, &actor_email)
                                    && let Ok(mut slot) = erased_capture.lock()
                                {
                                    *slot = removed_avatar_ids;
                                }
                                Ok(())
                            }),
                        )
                        .await
                    {
                        Ok(_) => {
                            if let Some(ref avatars) = self.avatars {
                                let ids = erased_group_avatars
                                    .lock()
                                    .ok()
                                    .map(|mut s| std::mem::take(&mut *s))
                                    .unwrap_or_default();
                                if !ids.is_empty() {
                                    avatars_deleted += avatars.delete_many(&ids).await?;
                                }
                            }
                            if was_member {
                                groups_left += 1;
                            }
                        }
                        Err(DomainError::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
        }

        // Step 3: Delete remaining personal collections, custom avatar file, and user profile.
        // Other members' notifications can also refer to the erased actor or wish target.
        if let Some(mail) = &self.mail {
            mail.discard_account(actor).await?;
        }
        budgets_deleted += self.budgets.delete_by_user(actor).await?;

        let mail_preferences_deleted = self.mail_prefs.find(actor).await?.is_some();
        self.mail_prefs.delete(actor).await?;

        let mail_activity_deleted = !self.mail_activity.list_for_user(actor, 1).await?.is_empty();
        self.mail_activity.delete_by_user(actor).await?;

        let mut consents_deleted = usize::from(
            self.consents
                .delete(&user_consent_subject_key(actor))
                .await?,
        );
        if let Some(anon_key) = anon_consent_subject {
            consents_deleted += usize::from(self.consents.delete(anon_key).await?);
        }

        // Atomically read & delete user profile under exclusive lock first so no concurrent
        // upload_my_avatar can commit a new avatar_id after we read it.
        let deleted_user = self.users.delete_and_return(actor).await?;
        if let Some(ref avatars) = self.avatars {
            let mut user_avatar_ids: Vec<AvatarId> = Vec::new();
            if let Some(aid) = user.custom_avatar_id {
                user_avatar_ids.push(aid);
            }
            if let Some(aid) = deleted_user.and_then(|u| u.custom_avatar_id)
                && !user_avatar_ids.contains(&aid)
            {
                user_avatar_ids.push(aid);
            }
            avatars_deleted += avatars.delete_many(&user_avatar_ids).await?;
        }

        Ok(AccountErasureResultView {
            erased_user_id: actor.clone(),
            sessions_revoked,
            claims_released,
            presents_deleted,
            groups_left,
            groups_deleted,
            budgets_deleted,
            consents_deleted,
            mail_preferences_deleted,
            mail_activity_deleted,
            avatars_deleted,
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
