use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock, watch};

mod grouping;
use grouping::MailQueue;

use crate::application::ports::{
    BudgetRepository, Clock, EmailGateway, GroupLock, GroupRepository, IdGenerator, MailActivityRepository,
    MailOutboxRepository, MailPreferencesRepository, OutboundEmail, PresentRepository, UserRepository,
};
use crate::domain::entities::{
    Group, MailActivityRecord, MailDeliveryStatus, MailDirection, MailEventKind, MailGrouping, MailPreferences,
    Present, RecipientTarget, ReminderScope, User,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, MailActivityId, UserId};
use crate::domain::mail_templates::{
    RenderedEmail, render_circle_invite_email, render_claim_released_email,
    render_claimed_wish_edited_email, render_claimed_wish_removed_email, render_group_deleted_email,
    render_member_joined_email, render_shopping_list_email, render_test_email,
    render_wish_added_email, render_wishlist_reminder_email,
};
use crate::domain::rules::{
    PENDING_INVITE_RESEND_COOLDOWN_SECONDS, compute_budget_summary, ensure_email_resend_cooldown,
    ensure_group_admin, is_present_recipient, project_for_buyer, resolve_member_email,
    sanitize_header_text, select_mail_recipients_for_group_event,
    select_mail_recipients_for_present_event, should_deliver_auto_mail, validate_optional_email,
    validate_optional_note,
};
use crate::domain::views::{
    MailBatchDeliveryResultView, MailDeliveryResultView, MailStatusView,
};

pub const MAIL_NOT_CONFIGURED_MESSAGE: &str = "Email delivery is not configured on this server. Set RESEND_API_KEY and MAIL_FROM to enable email sending.";

const MANUAL_RATE_LIMIT_MAX: usize = 20;
const MANUAL_RATE_LIMIT_WINDOW_MINUTES: i64 = 10;
const AUTO_RATE_LIMIT_MAX: usize = 30;
const AUTO_RATE_LIMIT_WINDOW_MINUTES: i64 = 5;
const MAX_RECIPIENT_NAME_LEN: usize = 100;
const MAX_INVITE_LIMITER_ENTRIES: usize = 4096;
const RECIPIENT_CROSS_GROUP_INVITE_MAX: usize = 5;
const RECIPIENT_CROSS_GROUP_WINDOW_MINUTES: i64 = 10;

type KeyedDigest = [u8; 32];

/// Single-mutex atomic invite throttle & in-flight deduplicator shared across ALL invite paths
/// (`POST /mail/invite`, `admin_add_member`, and `resend_pending_member_invite`).
///
/// Uses a per-process random 32-byte salt + SHA-256 digests so ZERO plaintext recipient email PII
/// is retained in RAM (GDPR Art. 5(1)(e) / Art. 17) and bounds memory with oldest-entry eviction
/// plus capacity shrinking.
struct InviteSendLimiter {
    salt: [u8; 32],
    in_flight: BTreeSet<KeyedDigest>,
    in_flight_recipients: HashMap<KeyedDigest, usize>,
    recent_group_cooldowns: HashMap<KeyedDigest, DateTime<Utc>>,
    recipient_burst: HashMap<KeyedDigest, VecDeque<DateTime<Utc>>>,
}

impl InviteSendLimiter {
    fn new() -> Self {
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        Self {
            salt,
            in_flight: BTreeSet::new(),
            in_flight_recipients: HashMap::new(),
            recent_group_cooldowns: HashMap::new(),
            recipient_burst: HashMap::new(),
        }
    }

    fn group_email_digest(&self, group_id: &GroupId, normalized_email: &str) -> KeyedDigest {
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update([0x01]);
        hasher.update(group_id.as_str().as_bytes());
        hasher.update([0x00]);
        hasher.update(normalized_email.trim().to_ascii_lowercase().as_bytes());
        hasher.finalize().into()
    }

    fn recipient_email_digest(&self, normalized_email: &str) -> KeyedDigest {
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update([0x02]);
        hasher.update(normalized_email.trim().to_ascii_lowercase().as_bytes());
        hasher.finalize().into()
    }

    fn prune(&mut self, now: DateTime<Utc>) {
        let cooldown = Duration::seconds(PENDING_INVITE_RESEND_COOLDOWN_SECONDS);
        self.recent_group_cooldowns
            .retain(|_, ts| now.signed_duration_since(*ts) < cooldown);
        if self.recent_group_cooldowns.capacity() > 256
            && self.recent_group_cooldowns.len() * 4 < self.recent_group_cooldowns.capacity()
        {
            self.recent_group_cooldowns
                .shrink_to(self.recent_group_cooldowns.len().max(64));
        }

        let burst_cutoff = now - Duration::minutes(RECIPIENT_CROSS_GROUP_WINDOW_MINUTES);
        self.recipient_burst.retain(|_, queue| {
            while queue.front().is_some_and(|ts| *ts <= burst_cutoff) {
                queue.pop_front();
            }
            !queue.is_empty()
        });
        if self.recipient_burst.capacity() > 256
            && self.recipient_burst.len() * 4 < self.recipient_burst.capacity()
        {
            self.recipient_burst
                .shrink_to(self.recipient_burst.len().max(64));
        }
    }

    fn decrement_in_flight_recipient(&mut self, recipient_key: KeyedDigest) {
        if let Some(count) = self.in_flight_recipients.get_mut(&recipient_key) {
            if *count <= 1 {
                self.in_flight_recipients.remove(&recipient_key);
            } else {
                *count -= 1;
            }
        }
        if self.in_flight_recipients.capacity() > 256
            && self.in_flight_recipients.len() * 4 < self.in_flight_recipients.capacity()
        {
            self.in_flight_recipients
                .shrink_to(self.in_flight_recipients.len().max(64));
        }
    }

    fn try_begin(
        &mut self,
        group_id: &GroupId,
        normalized_email: &str,
        recipient_label: &str,
        now: DateTime<Utc>,
    ) -> Result<(KeyedDigest, KeyedDigest), DomainError> {
        self.prune(now);
        let group_key = self.group_email_digest(group_id, normalized_email);
        let recipient_key = self.recipient_email_digest(normalized_email);

        if self.in_flight.contains(&group_key) {
            return Err(DomainError::RateLimited(
                "An invitation is already being sent to this person. Please wait a moment."
                    .to_owned(),
            ));
        }

        if let Some(&last_sent) = self.recent_group_cooldowns.get(&group_key) {
            ensure_email_resend_cooldown(last_sent, recipient_label, now)?;
        }

        let recent_count = self
            .recipient_burst
            .get(&recipient_key)
            .map_or(0, VecDeque::len);
        let in_flight_count = self
            .in_flight_recipients
            .get(&recipient_key)
            .copied()
            .unwrap_or(0);
        if recent_count.saturating_add(in_flight_count) >= RECIPIENT_CROSS_GROUP_INVITE_MAX {
            return Err(DomainError::RateLimited(
                "Too many circle invitations have been sent to this email address recently. Please try again shortly.".to_owned(),
            ));
        }

        self.in_flight.insert(group_key);
        *self.in_flight_recipients.entry(recipient_key).or_insert(0) += 1;
        Ok((group_key, recipient_key))
    }

    fn record_sent(
        &mut self,
        group_key: KeyedDigest,
        recipient_key: KeyedDigest,
        sent_at: DateTime<Utc>,
    ) {
        self.prune(sent_at);
        self.decrement_in_flight_recipient(recipient_key);

        if self.recent_group_cooldowns.len() >= MAX_INVITE_LIMITER_ENTRIES
            && !self.recent_group_cooldowns.contains_key(&group_key)
            && let Some(oldest_key) = self
                .recent_group_cooldowns
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| *k)
        {
            self.recent_group_cooldowns.remove(&oldest_key);
        }
        self.recent_group_cooldowns.insert(group_key, sent_at);

        if self.recipient_burst.len() >= MAX_INVITE_LIMITER_ENTRIES
            && !self.recipient_burst.contains_key(&recipient_key)
            && let Some(oldest_key) = self
                .recipient_burst
                .iter()
                .min_by_key(|(_, q)| q.front().copied().unwrap_or(sent_at))
                .map(|(k, _)| *k)
        {
            self.recipient_burst.remove(&oldest_key);
        }
        self.recipient_burst
            .entry(recipient_key)
            .or_default()
            .push_back(sent_at);
    }
}

/// RAII reservation preventing concurrent duplicate invitation sends for the same `(group_id, email)`
/// and reserving a cross-group per-recipient burst slot during network I/O.
/// Call `record_sent(sent_at)` after successful delivery and drop only after persisted metadata updates.
pub struct InFlightInviteGuard {
    limiter: Arc<StdMutex<InviteSendLimiter>>,
    group_key: KeyedDigest,
    recipient_key: KeyedDigest,
    recorded: AtomicBool,
}

impl InFlightInviteGuard {
    pub fn record_sent(&self, sent_at: DateTime<Utc>) {
        if !self.recorded.swap(true, Ordering::AcqRel) {
            let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
            limiter.record_sent(self.group_key, self.recipient_key, sent_at);
        }
    }
}

impl Drop for InFlightInviteGuard {
    fn drop(&mut self) {
        let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        limiter.in_flight.remove(&self.group_key);
        if !self.recorded.swap(true, Ordering::AcqRel) {
            limiter.decrement_in_flight_recipient(self.recipient_key);
        }
    }
}

pub struct MailService {
    email_gateway: Arc<dyn EmailGateway>,
    mail_prefs: Arc<dyn MailPreferencesRepository>,
    mail_activity: Arc<dyn MailActivityRepository>,
    group_lock: Arc<dyn GroupLock>,
    queue: MailQueue,
    preference_updates: RwLock<()>,
    notifications: watch::Sender<()>,
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    budgets: Arc<dyn BudgetRepository>,
    users: Arc<dyn UserRepository>,
    id_gen: Arc<dyn IdGenerator>,
    clock: Arc<dyn Clock>,
    app_public_url: String,
    rate_limiter: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
    auto_rate_limiter: Mutex<HashMap<UserId, VecDeque<DateTime<Utc>>>>,
    invite_limiter: Arc<StdMutex<InviteSendLimiter>>,
}

impl MailService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        email_gateway: Arc<dyn EmailGateway>,
        mail_prefs: Arc<dyn MailPreferencesRepository>,
        mail_activity: Arc<dyn MailActivityRepository>,
        outbox: Arc<dyn MailOutboxRepository>,
        group_lock: Arc<dyn GroupLock>,
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        budgets: Arc<dyn BudgetRepository>,
        users: Arc<dyn UserRepository>,
        id_gen: Arc<dyn IdGenerator>,
        clock: Arc<dyn Clock>,
        app_public_url: String,
    ) -> Result<Arc<Self>, DomainError> {
        let service = Arc::new(Self {
            email_gateway,
            mail_prefs,
            mail_activity,
            group_lock,
            queue: MailQueue::load(outbox)?,
            preference_updates: RwLock::new(()),
            notifications: watch::Sender::new(()),
            groups,
            presents,
            budgets,
            users,
            id_gen,
            clock,
            app_public_url,
            rate_limiter: Mutex::new(HashMap::new()),
            auto_rate_limiter: Mutex::new(HashMap::new()),
            invite_limiter: Arc::new(StdMutex::new(InviteSendLimiter::new())),
        });
        service.resume_pending()?;
        Ok(service)
    }

    pub fn status(&self) -> MailStatusView {
        MailStatusView {
            configured: self.email_gateway.is_configured(),
            provider: self.email_gateway.provider_name().to_owned(),
            from_address: self.email_gateway.sender_address().map(str::to_owned),
            app_public_url: self.app_public_url.clone(),
        }
    }

    pub async fn get_preferences(&self, actor: &UserId) -> Result<MailPreferences, DomainError> {
        if let Some(existing) = self.mail_prefs.find(actor).await? {
            return Ok(existing);
        }
        Ok(MailPreferences::default_for(actor.clone(), self.clock.now()))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_preferences(
        &self,
        actor: &UserId,
        all_emails_enabled: bool,
        notify_invites_and_membership: bool,
        notify_wishlist_updates: bool,
        notify_gift_coordination: bool,
        notify_circle_lifecycle: bool,
        grouping: Option<MailGrouping>,
    ) -> Result<MailPreferences, DomainError> {
        let _guard = self.preference_updates.write().await;
        // A crash can leave muted preferences committed before their outbox
        // cleanup. Finish that cancellation before a category can be re-enabled.
        let previous = self.get_preferences(actor).await?;
        self.discard_muted(&previous).await?;
        // Older clients omit the field. Keep their saved choice on category changes.
        let grouping = grouping.unwrap_or(previous.grouping);
        let prefs = MailPreferences {
            user_id: actor.clone(),
            all_emails_enabled,
            notify_invites_and_membership,
            notify_wishlist_updates,
            notify_gift_coordination,
            notify_circle_lifecycle,
            grouping,
            updated_at: self.clock.now(),
        };
        self.mail_prefs.save(&prefs).await?;
        self.discard_muted(&prefs).await?;
        Ok(prefs)
    }

    pub async fn list_activity(
        &self,
        actor: &UserId,
        limit: usize,
    ) -> Result<Vec<MailActivityRecord>, DomainError> {
        let clamped = if limit == 0 { 30 } else { limit.min(100) };
        self.mail_activity.list_for_user(actor, clamped).await
    }

    pub async fn send_test_email(
        &self,
        actor: &UserId,
    ) -> Result<MailDeliveryResultView, DomainError> {
        self.ensure_configured()?;
        let user = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;
        let recipient_email = validate_optional_email(Some(&user.email))?.ok_or_else(|| {
            DomainError::ValidationError("Your account does not have a valid email address.".to_owned())
        })?;

        self.consume_rate_limit(actor, 1).await?;

        let rendered = render_test_email(
            &user.name,
            self.email_gateway.provider_name(),
            self.email_gateway.sender_address().unwrap_or("unknown"),
            &self.app_public_url,
        );

        let result = self
            .deliver_and_log_manual(
                actor,
                None,
                None,
                MailEventKind::TestEmail,
                recipient_email,
                Some(user.name),
                rendered,
            )
            .await?;

        Ok(result)
    }

    /// Atomically verifies per-group 60s cooldown, cross-group recipient burst cap, and reserves
    /// an in-flight invite slot for `(group_id, email)` under a single mutex.
    pub fn try_begin_group_invite(
        &self,
        group_id: &GroupId,
        normalized_email: &str,
        recipient_label: &str,
        now: DateTime<Utc>,
    ) -> Result<InFlightInviteGuard, DomainError> {
        let mut limiter = self.invite_limiter.lock().unwrap_or_else(|e| e.into_inner());
        let (group_key, recipient_key) =
            limiter.try_begin(group_id, normalized_email, recipient_label, now)?;
        Ok(InFlightInviteGuard {
            limiter: Arc::clone(&self.invite_limiter),
            group_key,
            recipient_key,
            recorded: AtomicBool::new(false),
        })
    }

    pub async fn send_group_invite(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        raw_email: &str,
        recipient_name: Option<&str>,
        note: Option<&str>,
    ) -> Result<MailDeliveryResultView, DomainError> {
        self.ensure_configured()?;
        let recipient_email = validate_optional_email(Some(raw_email))?.ok_or_else(|| {
            DomainError::ValidationError("recipient email must not be empty".to_owned())
        })?;
        let clean_recipient_name = recipient_name
            .map(|n| sanitize_header_text(n, MAX_RECIPIENT_NAME_LEN))
            .filter(|n| !n.is_empty());
        let clean_note = validate_optional_note(note)?;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        let label = clean_recipient_name.as_deref().unwrap_or("this person");
        let now = self.clock.now();
        for pm in group
            .pending_members
            .iter()
            .filter(|pm| pm.email.eq_ignore_ascii_case(&recipient_email))
        {
            if let Some(last_sent) = pm.last_invited_at {
                ensure_email_resend_cooldown(last_sent, label, now)?;
            }
        }
        let guard = self.try_begin_group_invite(group_id, &recipient_email, label, now)?;

        let (delivery, sent_at) = self
            .send_group_invite_inner(
                actor,
                group,
                recipient_email,
                clean_recipient_name,
                clean_note,
            )
            .await?;

        if delivery.status == MailDeliveryStatus::Sent {
            guard.record_sent(sent_at);
        }
        Ok(delivery)
    }

    /// Sends a circle invitation email using a caller-held `InFlightInviteGuard` (acquired before
    /// dropping `group_lock` so there is zero TOCTOU race window). Returns `(delivery, sent_at)`
    /// sampled once immediately upon delivery.
    pub async fn send_group_invite_with_guard(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        raw_email: &str,
        recipient_name: Option<&str>,
        note: Option<&str>,
        _guard: &InFlightInviteGuard,
    ) -> Result<(MailDeliveryResultView, DateTime<Utc>), DomainError> {
        self.ensure_configured()?;
        let recipient_email = validate_optional_email(Some(raw_email))?.ok_or_else(|| {
            DomainError::ValidationError("recipient email must not be empty".to_owned())
        })?;
        let clean_recipient_name = recipient_name
            .map(|n| sanitize_header_text(n, MAX_RECIPIENT_NAME_LEN))
            .filter(|n| !n.is_empty());
        let clean_note = validate_optional_note(note)?;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        self.send_group_invite_inner(
            actor,
            group,
            recipient_email,
            clean_recipient_name,
            clean_note,
        )
        .await
    }

    async fn send_group_invite_inner(
        &self,
        actor: &UserId,
        group: Group,
        recipient_email: String,
        clean_recipient_name: Option<String>,
        clean_note: Option<String>,
    ) -> Result<(MailDeliveryResultView, DateTime<Utc>), DomainError> {
        let inviter = self
            .users
            .find_by_id(actor)
            .await?
            .ok_or(DomainError::Unauthorized)?;

        self.consume_rate_limit(actor, 1).await?;

        let rendered = render_circle_invite_email(
            &inviter.name,
            &group.name,
            &group.description,
            group.invite_code.as_str(),
            &self.app_public_url,
            clean_recipient_name.as_deref(),
            clean_note.as_deref(),
        );

        let delivery = self
            .deliver_and_log_manual(
                actor,
                Some(group.id),
                Some(group.name),
                MailEventKind::CircleInvite,
                recipient_email,
                clean_recipient_name,
                rendered,
            )
            .await?;
        let sent_at = self.clock.now();
        Ok((delivery, sent_at))
    }

    /// Sends a private shopping list & budget summary STRICTLY to `actor`'s own resolved email.
    pub async fn send_shopping_list(
        &self,
        actor: &UserId,
        group_id: &GroupId,
    ) -> Result<MailDeliveryResultView, DomainError> {
        self.ensure_configured()?;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        if !group.is_member(actor) {
            return Err(DomainError::NotGroupMember);
        }

        let users_map = self.load_group_users_map(&group).await?;
        let actor_user = users_map
            .get(actor)
            .cloned()
            .ok_or(DomainError::Unauthorized)?;
        let recipient_email = resolve_member_email(&actor_user).ok_or_else(|| {
            DomainError::ValidationError(
                "No valid verified email address is configured for your account.".to_owned(),
            )
        })?;

        self.consume_rate_limit(actor, 1).await?;

        let all_presents = self.presents.list_by_group(group_id).await?;
        let budget_plan = self.budgets.find(group_id, actor).await?;

        let mut mine: Vec<&Present> = all_presents
            .iter()
            .filter(|p| !is_present_recipient(p, actor, &group) && p.is_buyer(actor))
            .collect();
        mine.sort_by_key(|p| std::cmp::Reverse(p.claimed_at));

        let mut buying_views = Vec::with_capacity(mine.len());
        for present in mine {
            let target_name = resolve_target_name(present, &group, &users_map);
            // Privacy/COPPA: never include user or minor avatar URLs in outbound third-party emails.
            buying_views.push(project_for_buyer(
                present,
                actor,
                &group,
                target_name,
                None,
                Some(&users_map),
            )?);
        }

        let budget_summary =
            compute_budget_summary(&group, actor, &all_presents, budget_plan.as_ref());

        let rendered = render_shopping_list_email(
            &actor_user.name,
            &group.name,
            &self.app_public_url,
            &buying_views,
            &budget_summary,
        );

        self.deliver_and_log_manual(
            actor,
            Some(group.id),
            Some(group.name),
            MailEventKind::ShoppingListSummary,
            recipient_email,
            Some(actor_user.name),
            rendered,
        )
        .await
    }

    /// Sends spoiler-free wishlist reminder emails (group admins only).
    pub async fn send_wishlist_reminder(
        &self,
        actor: &UserId,
        group_id: &GroupId,
        scope: ReminderScope,
        note: Option<&str>,
    ) -> Result<MailBatchDeliveryResultView, DomainError> {
        self.ensure_configured()?;
        let clean_note = validate_optional_note(note)?;

        let group = self
            .groups
            .find_by_id(group_id)
            .await?
            .ok_or(DomainError::NotFound)?;
        ensure_group_admin(&group, actor)?;

        let users_map = self.load_group_users_map(&group).await?;
        let organizer_name = users_map
            .get(actor)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "Organizer".to_owned());

        struct ReminderTarget {
            user_id: Option<UserId>,
            name: String,
            email: String,
        }

        let targets: Vec<ReminderTarget> = match scope {
            ReminderScope::AllMembers => {
                let mut list = Vec::new();
                for uid in &group.member_ids {
                    if uid == actor {
                        continue;
                    }
                    if let Some(user) = users_map.get(uid)
                        && let Some(email) = resolve_member_email(user)
                    {
                        list.push(ReminderTarget {
                            user_id: Some(user.id.clone()),
                            name: user.name.clone(),
                            email,
                        });
                    }
                }
                list
            }
            ReminderScope::ZeroWishes => {
                let all_presents = self.presents.list_by_group(group_id).await?;
                let mut users_with_wishes: HashSet<UserId> = HashSet::new();
                for p in &all_presents {
                    if let RecipientTarget::AccountUser(uid) = p.effective_target() {
                        users_with_wishes.insert(uid);
                    }
                }
                let mut list = Vec::new();
                for uid in &group.member_ids {
                    if uid == actor || users_with_wishes.contains(uid) {
                        continue;
                    }
                    if let Some(user) = users_map.get(uid)
                        && let Some(email) = resolve_member_email(user)
                    {
                        list.push(ReminderTarget {
                            user_id: Some(user.id.clone()),
                            name: user.name.clone(),
                            email,
                        });
                    }
                }
                list
            }
            ReminderScope::Member(target_uid) => {
                if !group.is_member(&target_uid) {
                    return Err(DomainError::NotFound);
                }
                let user = users_map.get(&target_uid).ok_or(DomainError::NotFound)?;
                let email = resolve_member_email(user).ok_or_else(|| {
                    DomainError::ValidationError(
                        "Selected member does not have a valid email address.".to_owned(),
                    )
                })?;
                vec![ReminderTarget {
                    user_id: Some(user.id.clone()),
                    name: user.name.clone(),
                    email,
                }]
            }
            ReminderScope::ManagedPerson(mp_id) => {
                let mp = group
                    .find_managed_person(&mp_id)
                    .ok_or(DomainError::NotFound)?;
                let email = mp
                    .email
                    .as_deref()
                    .and_then(|e| validate_optional_email(Some(e)).ok().flatten())
                    .ok_or_else(|| {
                        DomainError::ValidationError(
                            "This non-login person does not have an email address saved.".to_owned(),
                        )
                    })?;
                vec![ReminderTarget {
                    user_id: None,
                    name: mp.name.clone(),
                    email,
                }]
            }
        };

        let mut results = Vec::with_capacity(targets.len());
        let mut to_send: Vec<ReminderTarget> = Vec::new();
        let mut skipped = 0usize;

        for target in targets {
            if let Some(ref uid) = target.user_id {
                let prefs = self.get_preferences(uid).await?;
                if !should_deliver_auto_mail(&prefs, MailEventKind::WishlistReminder) {
                    skipped += 1;
                    results.push(MailDeliveryResultView {
                        status: MailDeliveryStatus::SkippedDisabled,
                        provider: self.email_gateway.provider_name().to_owned(),
                        provider_message_id: None,
                        recipient_email: target.email,
                        subject: sanitize_header_text(
                            &format!("Friendly reminder: add your wishes to \"{}\"", group.name),
                            160,
                        ),
                        error_summary: Some(
                            "Recipient opted out of wishlist reminder emails".to_owned(),
                        ),
                    });
                    continue;
                }
            }
            to_send.push(target);
        }

        if !to_send.is_empty() {
            self.consume_rate_limit(actor, to_send.len()).await?;
        }

        let mut sent = 0usize;
        let mut failed = 0usize;

        for target in to_send {
            let rendered = render_wishlist_reminder_email(
                &organizer_name,
                &target.name,
                &group.name,
                &self.app_public_url,
                clean_note.as_deref(),
            );
            let idempotency_key = format!(
                "{}-{}",
                MailEventKind::WishlistReminder.as_str(),
                self.id_gen.next_mail_activity_id()
            );
            let outbound = OutboundEmail {
                to: target.email.clone(),
                subject: rendered.subject.clone(),
                html: rendered.html,
                text: rendered.text,
                idempotency_key,
                tags: vec![
                    (
                        "event".to_owned(),
                        MailEventKind::WishlistReminder.as_str().to_owned(),
                    ),
                    ("group_id".to_owned(), group.id.as_str().to_owned()),
                ],
            };

            let now = self.clock.now();
            match self.email_gateway.send(&outbound).await {
                Ok(receipt) => {
                    sent += 1;
                    let sender_log = MailActivityRecord {
                        id: self.id_gen.next_mail_activity_id(),
                        owner_user_id: actor.clone(),
                        group_id: Some(group.id.clone()),
                        group_name: Some(group.name.clone()),
                        event_kind: MailEventKind::WishlistReminder,
                        direction: MailDirection::SentByMe,
                        recipient_email: target.email.clone(),
                        recipient_name: Some(target.name.clone()),
                        subject: rendered.subject.clone(),
                        status: MailDeliveryStatus::Sent,
                        provider: receipt.provider.clone(),
                        provider_message_id: Some(receipt.provider_message_id.clone()),
                        error_summary: None,
                        created_at: now,
                    };
                    let _ = self.mail_activity.append(&sender_log).await;

                    if let Some(ref target_uid) = target.user_id
                        && target_uid != actor
                    {
                        let recipient_log = MailActivityRecord {
                            id: self.id_gen.next_mail_activity_id(),
                            owner_user_id: target_uid.clone(),
                            group_id: Some(group.id.clone()),
                            group_name: Some(group.name.clone()),
                            event_kind: MailEventKind::WishlistReminder,
                            direction: MailDirection::DeliveredToMe,
                            recipient_email: target.email.clone(),
                            recipient_name: Some(target.name.clone()),
                            subject: rendered.subject.clone(),
                            status: MailDeliveryStatus::Sent,
                            provider: receipt.provider.clone(),
                            provider_message_id: Some(receipt.provider_message_id.clone()),
                            error_summary: None,
                            created_at: now,
                        };
                        let _ = self.mail_activity.append(&recipient_log).await;
                    }

                    results.push(MailDeliveryResultView {
                        status: MailDeliveryStatus::Sent,
                        provider: receipt.provider,
                        provider_message_id: Some(receipt.provider_message_id),
                        recipient_email: target.email,
                        subject: rendered.subject,
                        error_summary: None,
                    });
                }
                Err(err) => {
                    failed += 1;
                    let err_summary = err.to_string();
                    tracing::warn!(
                        group_id = %group.id,
                        error = %err_summary,
                        "wishlist reminder delivery failed for recipient"
                    );
                    let fail_log = MailActivityRecord {
                        id: self.id_gen.next_mail_activity_id(),
                        owner_user_id: actor.clone(),
                        group_id: Some(group.id.clone()),
                        group_name: Some(group.name.clone()),
                        event_kind: MailEventKind::WishlistReminder,
                        direction: MailDirection::SentByMe,
                        recipient_email: target.email.clone(),
                        recipient_name: Some(target.name.clone()),
                        subject: rendered.subject.clone(),
                        status: MailDeliveryStatus::Failed,
                        provider: self.email_gateway.provider_name().to_owned(),
                        provider_message_id: None,
                        error_summary: Some(err_summary.clone()),
                        created_at: now,
                    };
                    let _ = self.mail_activity.append(&fail_log).await;
                    results.push(MailDeliveryResultView {
                        status: MailDeliveryStatus::Failed,
                        provider: self.email_gateway.provider_name().to_owned(),
                        provider_message_id: None,
                        recipient_email: target.email,
                        subject: rendered.subject,
                        error_summary: Some(err_summary),
                    });
                }
            }
        }

        Ok(MailBatchDeliveryResultView {
            attempted: results.len(),
            sent,
            skipped,
            failed,
            results,
        })
    }

    // -------------------------------------------------------------------------
    // Automatic notifications. Joins, new wishes and releases await local
    // admission under the mutation lock. Buyer-only edits and removals keep
    // claim-dependent disk writes off the request path to protect the surprise.
    // No mutation waits for the email provider.
    // -------------------------------------------------------------------------

    /// Each worker owns a receiver until its last enqueue or immediate delivery.
    /// No handle list or completed tasks accumulate between shutdowns.
    fn spawn_notification<F>(self: &Arc<Self>, work: impl FnOnce(Arc<Self>) -> F + Send + 'static)
    where
        F: Future<Output = ()> + Send,
    {
        if self.email_gateway.is_configured() {
            let svc = Arc::clone(self);
            let worker = self.notifications.subscribe();
            tokio::spawn(async move {
                work(svc).await;
                drop(worker);
            });
        }
    }

    pub async fn wait_for_notifications(&self) {
        self.notifications.closed().await;
    }

    /// Keep delivery order within an event. The worker does not inherit
    /// the mutation lock, so slow provider calls cannot hold it up.
    pub(super) fn spawn_immediate(
        self: &Arc<Self>,
        group: &Group,
        actor: &UserId,
        kind: MailEventKind,
        messages: Vec<(UserId, String, String, RenderedEmail)>,
    ) {
        if messages.is_empty() {
            return;
        }
        let group = group.clone();
        let actor = actor.clone();
        self.spawn_notification(move |svc| async move {
            for (recipient, email, name, rendered) in messages {
                // Earlier recipients may have kept this worker waiting on the provider.
                // Never send to a stale address or someone who opted out meanwhile.
                if !matches!(svc.groups.find_by_id(&group.id).await, Ok(Some(g))
                    if g.is_member(&recipient) && g.is_member(&actor))
                    || !matches!(svc.users.find_by_id(&recipient).await, Ok(Some(user))
                        if resolve_member_email(&user).as_ref() == Some(&email))
                    || !matches!(svc.get_preferences(&recipient).await, Ok(prefs)
                        if should_deliver_auto_mail(&prefs, kind))
                {
                    continue;
                }
                svc.deliver_and_log_auto(&actor, &recipient, &group, kind, email, name, rendered)
                    .await;
            }
        });
    }

    pub fn spawn_notify_claimed_wish_edited(
        self: &Arc<Self>,
        group: Group,
        actor_id: UserId,
        previous_present: Present,
        updated_present: Present,
    ) {
        self.spawn_notification(|svc| async move {
            svc.notify_claimed_wish_edited(&group, &actor_id, &previous_present, &updated_present)
                .await;
        });
    }

    pub fn spawn_notify_claimed_wish_removed(
        self: &Arc<Self>,
        group: Group,
        actor_id: UserId,
        removed_present: Present,
    ) {
        self.spawn_notification(|svc| async move {
            svc.notify_claimed_wish_removed(&group, &actor_id, &removed_present)
                .await;
        });
    }

    pub fn spawn_notify_group_deleted(
        self: &Arc<Self>,
        group: Group,
        actor_id: UserId,
        members: Vec<User>,
    ) {
        self.spawn_notification(|svc| async move {
            svc.notify_group_deleted(&group, &actor_id, &members).await;
        });
    }

    pub async fn notify_member_joined(self: &Arc<Self>, group: &Group, joined_user: &User) {
        if !self.email_gateway.is_configured() {
            return;
        }
        let recipient_ids = select_mail_recipients_for_group_event(
            group,
            &joined_user.id,
            MailEventKind::MemberJoined,
        );
        let mut immediate = Vec::new();
        for uid in recipient_ids {
            let Ok(Some(organizer)) = self.users.find_by_id(&uid).await else {
                continue;
            };
            let Some(email) = resolve_member_email(&organizer) else {
                continue;
            };
            if !self
                .should_send_now(
                    group,
                    &uid,
                    &joined_user.id,
                    MailEventKind::MemberJoined,
                    None,
                )
                .await
            {
                continue;
            }
            let rendered = render_member_joined_email(
                &organizer.name,
                &joined_user.name,
                &group.name,
                group.member_ids.len(),
                &self.app_public_url,
            );
            immediate.push((uid, email, organizer.name, rendered));
        }
        self.spawn_immediate(
            group,
            &joined_user.id,
            MailEventKind::MemberJoined,
            immediate,
        );
    }

    /// Queue the grouped recipients before committing this fresh wish ID.
    /// The caller holds the exclusive group lock until creation finishes.
    /// Only then may it dispatch the returned individual messages.
    pub(super) async fn prepare_wish_added(
        self: &Arc<Self>,
        group: &Group,
        actor_id: &UserId,
        present: &Present,
    ) -> Vec<(UserId, String, String, RenderedEmail)> {
        if !self.email_gateway.is_configured() {
            return Vec::new();
        }
        let recipient_ids = select_mail_recipients_for_present_event(
            group,
            present,
            actor_id,
            MailEventKind::WishAdded,
        );
        if recipient_ids.is_empty() {
            return Vec::new();
        }
        let Ok(users_map) = self.load_group_users_map(group).await else {
            return Vec::new();
        };
        let author_name = users_map
            .get(actor_id)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "A member".to_owned());
        let wish_target_name = resolve_target_name(present, group, &users_map);

        let mut immediate = Vec::new();
        for uid in recipient_ids {
            let Some(recipient) = users_map.get(&uid) else {
                continue;
            };
            let Some(email) = resolve_member_email(recipient) else {
                continue;
            };
            if !self
                .should_send_now(
                    group,
                    &uid,
                    actor_id,
                    MailEventKind::WishAdded,
                    Some(present),
                )
                .await
            {
                continue;
            }
            let rendered = render_wish_added_email(
                &recipient.name,
                &author_name,
                &wish_target_name,
                &group.name,
                present,
                &group.currency,
                &self.app_public_url,
            );
            immediate.push((uid, email, recipient.name.clone(), rendered));
        }
        immediate
    }

    pub async fn notify_claimed_wish_edited(
        self: &Arc<Self>,
        group: &Group,
        actor_id: &UserId,
        previous_present: &Present,
        updated_present: &Present,
    ) {
        if !self.email_gateway.is_configured() {
            return;
        }
        let recipient_ids = select_mail_recipients_for_present_event(
            group,
            previous_present,
            actor_id,
            MailEventKind::ClaimedWishEdited,
        );
        if recipient_ids.is_empty() {
            return;
        }
        let _guard = self.group_lock.read_lock(&group.id).await;
        let Ok(Some(current)) = self.groups.find_by_id(&group.id).await else {
            return;
        };
        if !current.is_member(actor_id)
            || matches!(previous_present.effective_target(), RecipientTarget::AccountUser(ref id) if !current.is_member(id))
        {
            return;
        }
        let Ok(users_map) = self.load_group_users_map(&current).await else {
            return;
        };
        let previous_target_name = resolve_target_name(previous_present, group, &users_map);
        let updated_target_name = resolve_target_name(updated_present, group, &users_map);

        let mut immediate = Vec::new();
        for buyer_id in recipient_ids {
            if !current.is_member(&buyer_id)
                || is_present_recipient(previous_present, &buyer_id, &current)
            {
                continue;
            }
            let Some(buyer) = users_map.get(&buyer_id) else {
                continue;
            };
            let Some(email) = resolve_member_email(buyer) else {
                continue;
            };
            if !self
                .should_send_now(
                    group,
                    &buyer_id,
                    actor_id,
                    MailEventKind::ClaimedWishEdited,
                    Some(previous_present),
                )
                .await
            {
                continue;
            }
            let buyer_is_new_recipient = is_present_recipient(updated_present, &buyer_id, group);
            let rendered = render_claimed_wish_edited_email(
                &buyer.name,
                &group.name,
                &previous_target_name,
                &updated_target_name,
                buyer_is_new_recipient,
                previous_present,
                updated_present,
                &group.currency,
                &self.app_public_url,
            );
            immediate.push((buyer_id, email, buyer.name.clone(), rendered));
        }
        self.spawn_immediate(group, actor_id, MailEventKind::ClaimedWishEdited, immediate);
    }

    pub async fn notify_claimed_wish_removed(
        self: &Arc<Self>,
        group: &Group,
        actor_id: &UserId,
        removed_present: &Present,
    ) {
        if !self.email_gateway.is_configured() {
            return;
        }
        let recipient_ids = select_mail_recipients_for_present_event(
            group,
            removed_present,
            actor_id,
            MailEventKind::ClaimedWishRemoved,
        );
        if recipient_ids.is_empty() {
            return;
        }
        let _guard = self.group_lock.read_lock(&group.id).await;
        let Ok(Some(current)) = self.groups.find_by_id(&group.id).await else {
            return;
        };
        if !current.is_member(actor_id)
            || matches!(removed_present.effective_target(), RecipientTarget::AccountUser(ref id) if !current.is_member(id))
        {
            return;
        }
        let Ok(users_map) = self.load_group_users_map(&current).await else {
            return;
        };
        let wish_target_name = resolve_target_name(removed_present, group, &users_map);

        let mut immediate = Vec::new();
        for buyer_id in recipient_ids {
            if !current.is_member(&buyer_id)
                || is_present_recipient(removed_present, &buyer_id, &current)
            {
                continue;
            }
            let Some(buyer) = users_map.get(&buyer_id) else {
                continue;
            };
            let Some(email) = resolve_member_email(buyer) else {
                continue;
            };
            if !self
                .should_send_now(
                    group,
                    &buyer_id,
                    actor_id,
                    MailEventKind::ClaimedWishRemoved,
                    Some(removed_present),
                )
                .await
            {
                continue;
            }
            let rendered = render_claimed_wish_removed_email(
                &buyer.name,
                &group.name,
                &wish_target_name,
                removed_present,
                &group.currency,
                &self.app_public_url,
            );
            immediate.push((buyer_id, email, buyer.name.clone(), rendered));
        }
        self.spawn_immediate(
            group,
            actor_id,
            MailEventKind::ClaimedWishRemoved,
            immediate,
        );
    }

    pub async fn notify_claim_released(
        self: &Arc<Self>,
        group: &Group,
        actor_id: &UserId,
        present: &Present,
    ) {
        if !self.email_gateway.is_configured() {
            return;
        }
        let recipient_ids = select_mail_recipients_for_present_event(
            group,
            present,
            actor_id,
            MailEventKind::ClaimReleased,
        );
        if recipient_ids.is_empty() {
            return;
        }
        let Ok(users_map) = self.load_group_users_map(group).await else {
            return;
        };
        let wish_target_name = resolve_target_name(present, group, &users_map);

        let mut immediate = Vec::new();
        for peer_id in recipient_ids {
            let Some(peer) = users_map.get(&peer_id) else {
                continue;
            };
            let Some(email) = resolve_member_email(peer) else {
                continue;
            };
            if !self
                .should_send_now(
                    group,
                    &peer_id,
                    actor_id,
                    MailEventKind::ClaimReleased,
                    Some(present),
                )
                .await
            {
                continue;
            }
            let rendered = render_claim_released_email(
                &peer.name,
                &group.name,
                &wish_target_name,
                present,
                &group.currency,
                &self.app_public_url,
            );
            immediate.push((peer_id, email, peer.name.clone(), rendered));
        }
        self.spawn_immediate(group, actor_id, MailEventKind::ClaimReleased, immediate);
    }

    pub async fn notify_group_deleted(
        self: &Arc<Self>,
        group: &Group,
        actor_id: &UserId,
        members: &[User],
    ) {
        if !self.email_gateway.is_configured() {
            return;
        }
        let recipient_ids =
            select_mail_recipients_for_group_event(group, actor_id, MailEventKind::GroupDeleted);
        if recipient_ids.is_empty() {
            return;
        }
        let users_map: HashMap<UserId, &User> = members.iter().map(|u| (u.id.clone(), u)).collect();
        let organizer_name = users_map
            .get(actor_id)
            .map(|u| u.name.clone())
            .unwrap_or_else(|| "The organizer".to_owned());

        for uid in recipient_ids {
            let Some(member) = users_map.get(&uid) else {
                continue;
            };
            let Some(email) = resolve_member_email(member) else {
                continue;
            };
            if !self
                .should_send_now(group, &uid, actor_id, MailEventKind::GroupDeleted, None)
                .await
            {
                continue;
            }
            let rendered = render_group_deleted_email(
                &member.name,
                &organizer_name,
                &group.name,
                &self.app_public_url,
            );
            self.deliver_and_log_auto(
                actor_id,
                &uid,
                group,
                MailEventKind::GroupDeleted,
                email,
                member.name.clone(),
                rendered,
            )
            .await;
        }
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    pub fn ensure_configured(&self) -> Result<(), DomainError> {
        if !self.email_gateway.is_configured() {
            return Err(DomainError::ValidationError(
                MAIL_NOT_CONFIGURED_MESSAGE.to_owned(),
            ));
        }
        Ok(())
    }

    async fn consume_rate_limit(
        &self,
        actor: &UserId,
        requested: usize,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let cutoff = now - Duration::minutes(MANUAL_RATE_LIMIT_WINDOW_MINUTES);
        let mut map = self.rate_limiter.lock().await;

        // Prune expired timestamps across the table to keep memory bounded
        map.retain(|_, queue| {
            while queue.front().is_some_and(|ts| *ts < cutoff) {
                queue.pop_front();
            }
            !queue.is_empty()
        });

        let entry = map.entry(actor.clone()).or_default();
        if entry.len() + requested > MANUAL_RATE_LIMIT_MAX {
            return Err(DomainError::RateLimited(format!(
                "Email rate limit reached ({MANUAL_RATE_LIMIT_MAX} manual emails per {MANUAL_RATE_LIMIT_WINDOW_MINUTES} minutes). Please try again shortly."
            )));
        }
        for _ in 0..requested {
            entry.push_back(now);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_and_log_manual(
        &self,
        actor: &UserId,
        group_id: Option<GroupId>,
        group_name: Option<String>,
        event_kind: MailEventKind,
        recipient_email: String,
        recipient_name: Option<String>,
        rendered: RenderedEmail,
    ) -> Result<MailDeliveryResultView, DomainError> {
        let activity_id = self.id_gen.next_mail_activity_id();
        let idempotency_key = format!("{}-{}", event_kind.as_str(), activity_id);
        let mut tags = vec![("event".to_owned(), event_kind.as_str().to_owned())];
        if let Some(ref gid) = group_id {
            tags.push(("group_id".to_owned(), gid.as_str().to_owned()));
        }

        let outbound = OutboundEmail {
            to: recipient_email.clone(),
            subject: rendered.subject.clone(),
            html: rendered.html,
            text: rendered.text,
            idempotency_key,
            tags,
        };

        let now = self.clock.now();
        match self.email_gateway.send(&outbound).await {
            Ok(receipt) => {
                let record = MailActivityRecord {
                    id: activity_id,
                    owner_user_id: actor.clone(),
                    group_id,
                    group_name,
                    event_kind,
                    direction: MailDirection::SentByMe,
                    recipient_email: recipient_email.clone(),
                    recipient_name,
                    subject: rendered.subject.clone(),
                    status: MailDeliveryStatus::Sent,
                    provider: receipt.provider.clone(),
                    provider_message_id: Some(receipt.provider_message_id.clone()),
                    error_summary: None,
                    created_at: now,
                };
                if let Err(err) = self.mail_activity.append(&record).await {
                    tracing::warn!(error = %err, "failed to persist manual mail activity log");
                }
                Ok(MailDeliveryResultView {
                    status: MailDeliveryStatus::Sent,
                    provider: receipt.provider,
                    provider_message_id: Some(receipt.provider_message_id),
                    recipient_email,
                    subject: rendered.subject,
                    error_summary: None,
                })
            }
            Err(err) => {
                let record = MailActivityRecord {
                    id: activity_id,
                    owner_user_id: actor.clone(),
                    group_id,
                    group_name,
                    event_kind,
                    direction: MailDirection::SentByMe,
                    recipient_email,
                    recipient_name,
                    subject: rendered.subject,
                    status: MailDeliveryStatus::Failed,
                    provider: self.email_gateway.provider_name().to_owned(),
                    provider_message_id: None,
                    error_summary: Some(err.to_string()),
                    created_at: now,
                };
                let _ = self.mail_activity.append(&record).await;
                Err(err)
            }
        }
    }

    /// Per-actor sliding-window rate limiter for background automatic notifications
    /// (max 30 auto-emails per 5 minutes per triggering actor). Silently returns `false`
    /// when exceeded to protect Resend quotas while preserving zero error oracle.
    async fn try_consume_auto_rate_limit(&self, actors: &HashSet<UserId>) -> bool {
        let now = self.clock.now();
        let cutoff = now - Duration::minutes(AUTO_RATE_LIMIT_WINDOW_MINUTES);
        let mut map = self.auto_rate_limiter.lock().await;

        map.retain(|_, queue| {
            while queue.front().is_some_and(|ts| *ts < cutoff) {
                queue.pop_front();
            }
            !queue.is_empty()
        });

        // Reserve all contributors atomically so a throttled actor cannot
        // cause a partial summary or charge other actors for a deferred send.
        if actors.iter().any(|id| map.get(id).is_some_and(|q| q.len() >= AUTO_RATE_LIMIT_MAX)) {
            return false;
        }
        for id in actors {
            map.entry(id.clone()).or_default().push_back(now);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver_and_log_auto(
        &self,
        actor_id: &UserId,
        recipient_user_id: &UserId,
        group: &Group,
        event_kind: MailEventKind,
        recipient_email: String,
        recipient_name: String,
        rendered: RenderedEmail,
    ) {
        if !self.try_consume_auto_rate_limit(&HashSet::from([actor_id.clone()])).await {
            tracing::warn!(
                actor_id = %actor_id,
                event = event_kind.as_str(),
                group_id = %group.id,
                "automatic email dropped due to per-actor burst rate limit"
            );
            return;
        }

        self.send_auto_email(
            self.id_gen.next_mail_activity_id(),
            recipient_user_id,
            group,
            event_kind,
            recipient_email,
            recipient_name,
            rendered,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_auto_email(
        &self,
        activity_id: MailActivityId,
        recipient_user_id: &UserId,
        group: &Group,
        event_kind: MailEventKind,
        recipient_email: String,
        recipient_name: String,
        rendered: RenderedEmail,
    ) -> bool {
        let idempotency_key = format!("{}-{}", event_kind.as_str(), activity_id);
        let outbound = OutboundEmail {
            to: recipient_email.clone(),
            subject: rendered.subject.clone(),
            html: rendered.html,
            text: rendered.text,
            idempotency_key,
            tags: vec![
                ("event".to_owned(), event_kind.as_str().to_owned()),
                ("group_id".to_owned(), group.id.as_str().to_owned()),
            ],
        };

        let now = self.clock.now();
        let record = match self.email_gateway.send(&outbound).await {
            Ok(receipt) => MailActivityRecord {
                id: activity_id,
                owner_user_id: recipient_user_id.clone(),
                group_id: Some(group.id.clone()),
                group_name: Some(group.name.clone()),
                event_kind,
                direction: MailDirection::DeliveredToMe,
                recipient_email,
                recipient_name: Some(recipient_name),
                subject: rendered.subject,
                status: MailDeliveryStatus::Sent,
                provider: receipt.provider,
                provider_message_id: Some(receipt.provider_message_id),
                error_summary: None,
                created_at: now,
            },
            Err(err) => {
                tracing::warn!(
                    event = event_kind.as_str(),
                    group_id = %group.id,
                    recipient_user_id = %recipient_user_id,
                    error = %err,
                    "automatic email delivery failed"
                );
                MailActivityRecord {
                    id: activity_id,
                    owner_user_id: recipient_user_id.clone(),
                    group_id: Some(group.id.clone()),
                    group_name: Some(group.name.clone()),
                    event_kind,
                    direction: MailDirection::DeliveredToMe,
                    recipient_email,
                    recipient_name: Some(recipient_name),
                    subject: rendered.subject,
                    status: MailDeliveryStatus::Failed,
                    provider: self.email_gateway.provider_name().to_owned(),
                    provider_message_id: None,
                    error_summary: Some(err.to_string()),
                    created_at: now,
                }
            }
        };

        let sent = record.status == MailDeliveryStatus::Sent;
        // Erasure removes circle membership before deleting activity. Recheck
        // under the shared lock so a slow provider cannot recreate those logs.
        let _guard = self.group_lock.read_lock(&group.id).await;
        if event_kind != MailEventKind::GroupDeleted
            && !matches!(self.groups.find_by_id(&group.id).await, Ok(Some(g)) if g.is_member(recipient_user_id))
        {
            return sent;
        }
        if let Err(err) = self.mail_activity.append(&record).await {
            tracing::warn!(
                user_id = %recipient_user_id,
                error = %err,
                "failed to persist automatic mail activity record"
            );
        }
        sent
    }

    async fn load_group_users_map(
        &self,
        group: &Group,
    ) -> Result<HashMap<UserId, User>, DomainError> {
        let users = self.users.find_many_by_ids(&group.member_ids).await?;
        Ok(users.into_iter().map(|u| (u.id.clone(), u)).collect())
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
