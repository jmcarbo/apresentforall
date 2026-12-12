//! Durable grouped mail. A single worker owns each id. The record remains
//! recoverable through timer expiry, provider I/O and activity logging.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, Semaphore, oneshot, watch};
use tokio::time::{Instant, sleep_until};

use super::MailService;
use crate::application::ports::MailOutboxRepository;
use crate::domain::entities::{
    Group, MAX_MAIL_BATCHES, MAX_PENDING_MAIL_EVENTS, MailBatch, MailDeliveryStatus, MailEventKind,
    MailGrouping, MailPreferences, PendingMailEvent, Present, RecipientTarget,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, MailActivityId, UserId};
use crate::domain::mail_policy::{CurrentWish, pending_count};
use crate::domain::mail_templates::render_grouped_email;
use crate::domain::rules::{
    is_present_recipient, is_target_recipient, resolve_member_email, should_deliver_auto_mail,
};

const WINDOW: Duration = Duration::from_secs(300);
const RETRY_DELAY: Duration = Duration::from_secs(30);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(15 * 60);
// Even with maximum-length ids, a full record fits the 4 MiB encrypted file limit.
const MAX_DISTINCT_PER_BATCH: usize = 4096;

fn remaining_delay(batch: &MailBatch, now: DateTime<Utc>) -> Duration {
    if batch.sealed {
        return Duration::ZERO;
    }
    (batch.deadline - now)
        .to_std()
        .unwrap_or_default()
        .min(WINDOW)
}

struct Entry {
    batch: MailBatch,
    // Removing a record also wakes its sleeping worker to release its resources.
    cancel: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
struct Pending {
    entries: HashMap<MailActivityId, Entry>,
    count: usize,
}

impl Pending {
    fn restore(&mut self, batch: MailBatch) -> Result<(), DomainError> {
        let invalid = || DomainError::StorageError("invalid mail outbox record".into());
        if !MailGrouping::All.groups(batch.kind)
            || batch.events.is_empty()
            || batch.events.len() > MAX_DISTINCT_PER_BATCH
            || self.entries.len() >= MAX_MAIL_BATCHES
            || self.entries.contains_key(&batch.id)
        {
            return Err(invalid());
        }
        let mut count = self.count;
        for event in &batch.events {
            if event.actor == batch.recipient
                || event.wish.is_none() != (batch.kind == MailEventKind::MemberJoined)
            {
                return Err(invalid());
            }
            count = pending_count(count, event.count).ok_or_else(invalid)?;
        }
        self.count = count;
        self.entries.insert(
            batch.id.clone(),
            Entry {
                batch,
                cancel: None,
            },
        );
        Ok(())
    }

    fn remove(&mut self, id: &MailActivityId) {
        if let Some(entry) = self.entries.remove(id) {
            self.count -= entry.batch.events.iter().map(|e| e.count).sum::<usize>();
        }
    }

    fn open(
        &self,
        recipient: &UserId,
        group: &GroupId,
        kind: MailEventKind,
        now: DateTime<Utc>,
    ) -> Option<&MailBatch> {
        self.entries.values().map(|e| &e.batch).find(|b| {
            !b.sealed
                && b.deadline > now
                && b.recipient == *recipient
                && b.group == *group
                && b.kind == kind
                && b.events.len() < MAX_DISTINCT_PER_BATCH
        })
    }
}

pub(super) struct MailQueue {
    store: Arc<dyn MailOutboxRepository>,
    pending: Arc<Mutex<Pending>>,
    flush: watch::Sender<()>,
    deliveries: Semaphore,
}

impl MailQueue {
    pub(super) fn load(store: Arc<dyn MailOutboxRepository>) -> Result<Self, DomainError> {
        let mut pending = Pending::default();
        for batch in store.load()? {
            pending.restore(batch)?;
        }
        Ok(Self {
            store,
            pending: Arc::new(Mutex::new(pending)),
            flush: watch::Sender::new(()),
            deliveries: Semaphore::new(8),
        })
    }

    async fn retire(&self, id: &MailActivityId) -> Result<(), DomainError> {
        let mut pending = self.pending.lock().await;
        self.store.delete(id).await?;
        pending.remove(id);
        Ok(())
    }

    // Serialize deletion with admission and sealing. Never write a worker's stale
    // snapshot back over a more recent cancellation or account erasure.
    async fn discard(
        &self,
        remove: impl Fn(&MailBatch, &PendingMailEvent) -> bool,
    ) -> Result<(), DomainError> {
        let mut pending = self.pending.lock().await;
        let ids: Vec<_> = pending.entries.keys().cloned().collect();
        for id in ids {
            let old = &pending.entries[&id].batch;
            if !old.events.iter().any(|e| remove(old, e)) {
                continue;
            }
            let mut next = old.clone();
            next.events.retain(|e| !remove(old, e));
            if next.events.is_empty() {
                self.store.delete(&id).await?;
                pending.remove(&id);
            } else {
                let removed: usize = old
                    .events
                    .iter()
                    .filter(|e| remove(old, e))
                    .map(|e| e.count)
                    .sum();
                let write = self.store.save(&next).await?;
                pending.entries.get_mut(&id).unwrap().batch = next;
                pending.count -= removed;
                write.require_durable()?;
            }
        }
        Ok(())
    }
}

impl MailService {
    pub(super) fn resume_pending(self: &Arc<Self>) -> Result<(), DomainError> {
        // Called once at construction, before the service is shared. Mail can
        // be temporarily disabled without destroying or sending pending work.
        let mut pending = self
            .queue
            .pending
            .try_lock()
            .expect("unpublished mail queue");
        if !self.email_gateway.is_configured() || pending.entries.is_empty() {
            return Ok(());
        }
        tokio::runtime::Handle::try_current().map_err(|_| {
            DomainError::StorageError("mail recovery requires a running Tokio runtime".into())
        })?;
        for entry in pending.entries.values_mut() {
            self.schedule(entry);
        }
        Ok(())
    }

    pub(super) async fn discard_muted(&self, prefs: &MailPreferences) -> Result<(), DomainError> {
        self.queue
            .discard(|b, _| {
                b.recipient == prefs.user_id && !should_deliver_auto_mail(prefs, b.kind)
            })
            .await
    }

    pub(crate) async fn discard_group(&self, group: &GroupId) -> Result<(), DomainError> {
        self.queue.discard(|b, _| b.group == *group).await
    }

    pub(crate) async fn discard_account(&self, user: &UserId) -> Result<(), DomainError> {
        self.queue.discard(|b, e| {
            b.recipient == *user || e.actor == *user
                || matches!(&e.wish, Some((_, RecipientTarget::AccountUser(target))) if target == user)
        }).await
    }

    /// The caller already selected eligible recipients under the group lock.
    pub(super) async fn should_send_now(
        self: &Arc<Self>,
        group: &Group,
        recipient: &UserId,
        actor: &UserId,
        kind: MailEventKind,
        present: Option<&Present>,
    ) -> bool {
        let _guard = self.preference_updates.read().await;
        let Ok(prefs) = self.get_preferences(recipient).await else {
            tracing::warn!("failed to load mail preferences, skipping automatic email");
            return false;
        };
        if !should_deliver_auto_mail(&prefs, kind) {
            return false;
        }
        if !prefs.grouping.groups(kind) {
            return true;
        }

        let mut pending = self.queue.pending.clone().lock_owned().await;
        let now = self.clock.now();
        let existing = pending.open(recipient, &group.id, kind, now);
        if pending.count >= MAX_PENDING_MAIL_EVENTS
            || (existing.is_none() && pending.entries.len() >= MAX_MAIL_BATCHES)
        {
            // Do not evict accepted deliveries or silently lose a new event.
            tracing::warn!("mail outbox full, falling back to individual delivery");
            return true;
        }
        let mut batch = existing.cloned().unwrap_or_else(|| MailBatch {
            id: self.id_gen.next_mail_activity_id(),
            recipient: recipient.clone(),
            group: group.id.clone(),
            kind,
            deadline: now + WINDOW,
            sealed: false,
            events: Vec::new(),
        });
        let wish = present.map(|p| (p.id.clone(), p.effective_target()));
        if let Some(e) = batch
            .events
            .iter_mut()
            .find(|e| e.actor == *actor && e.wish == wish)
        {
            e.count += 1;
        } else {
            batch.events.push(PendingMailEvent {
                actor: actor.clone(),
                wish,
                count: 1,
            });
        }

        // The filesystem rename can finish even if the request is cancelled.
        // Move the guard into the commit task so publication and scheduling
        // cannot be interrupted between the rename and an opt-out or erasure.
        let service = Arc::clone(self);
        let commit = tokio::spawn(async move {
            // A visible replacement must join the worker even if the directory
            // sync failed. Falling back now would create a second delivery ID.
            let write = service.queue.store.save(&batch).await?;
            if let Err(err) = write.require_durable() {
                tracing::error!(error = %err, "mail batch published but durability unconfirmed");
            }
            pending.count += 1;
            if let Some(entry) = pending.entries.get_mut(&batch.id) {
                entry.batch = batch;
            } else {
                let mut entry = Entry {
                    batch,
                    cancel: None,
                };
                service.schedule(&mut entry);
                pending.entries.insert(entry.batch.id.clone(), entry);
            }
            Ok::<_, DomainError>(())
        });
        match commit.await {
            Ok(Ok(())) => false,
            Ok(Err(err)) => {
                tracing::error!(error = %err, "mail outbox unavailable, falling back to individual delivery");
                true
            }
            Err(err) => {
                tracing::error!(error = %err, "mail outbox task interrupted");
                false
            }
        }
    }

    fn schedule(self: &Arc<Self>, entry: &mut Entry) {
        let batch = &entry.batch;
        let id = batch.id.clone();
        let mut wake = Instant::now() + remaining_delay(batch, self.clock.now());
        let weak = Arc::downgrade(self);
        let mut flush = self.queue.flush.subscribe();
        let (cancel, mut cancelled) = oneshot::channel();
        entry.cancel = Some(cancel);
        tokio::spawn(async move {
            let mut delay = RETRY_DELAY;
            loop {
                let shutdown = tokio::select! {
                    _ = &mut cancelled => break,
                    _ = sleep_until(wake) => false,
                    _ = flush.changed() => true,
                };
                let Some(service) = weak.upgrade() else { break };
                let _permit = service.queue.deliveries.acquire().await.unwrap();
                match service.attempt(&id).await {
                    Ok(()) => break,
                    Err(err) => tracing::warn!(error = %err, "retaining pending mail for retry"),
                }
                // During graceful stop, leave unsuccessful work for the next boot.
                if shutdown || flush.has_changed().unwrap_or(true) {
                    break;
                }
                wake = Instant::now() + delay;
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        });
    }

    /// After HTTP shutdown, finish dispatching accepted mutations and wake all
    /// timers. A timer that already fired also holds its receiver through delivery.
    pub async fn flush_pending(&self) {
        // Give in-flight workers time to join their windows. If an immediate
        // send stalls, drain existing buckets while waiting for late arrivals.
        if tokio::time::timeout(Duration::from_secs(1), self.wait_for_notifications())
            .await
            .is_err()
        {
            self.queue.flush.send_replace(());
            self.wait_for_notifications().await;
        }
        self.queue.flush.send_replace(());
        self.wait_for_grouped_delivery().await;
    }

    /// Wait for timers and sends to complete without shortening their windows.
    pub async fn wait_for_grouped_delivery(&self) {
        self.queue.flush.closed().await;
    }

    async fn attempt(&self, id: &MailActivityId) -> Result<(), DomainError> {
        let batch = {
            let mut pending = self.queue.pending.lock().await;
            let Some(entry) = pending.entries.get_mut(id) else {
                return Ok(());
            };
            let mut batch = entry.batch.clone();
            if !batch.sealed {
                batch.sealed = true;
                self.queue.store.save(&batch).await?.require_durable()?;
                entry.batch.sealed = true;
            }
            batch
        };
        // A crash between recording success and unlinking the outbox file must
        // not issue another request, even after provider idempotency expires.
        if !self
            .mail_activity
            .list_for_user(&batch.recipient, 100)
            .await?
            .iter()
            .any(|r| r.id == *id && r.status == MailDeliveryStatus::Sent)
        {
            self.deliver_grouped(&batch).await?;
        }
        self.queue.retire(id).await
    }

    async fn still_visible(
        &self,
        batch: &MailBatch,
        event: &PendingMailEvent,
        group: &Group,
    ) -> Result<bool, DomainError> {
        use MailEventKind::*;
        if event.actor == batch.recipient || !group.is_member(&event.actor) {
            return Ok(false);
        }
        let Some((id, old_target)) = &event.wish else {
            return Ok(batch.kind == MemberJoined && group.created_by == batch.recipient);
        };
        if matches!(old_target, RecipientTarget::AccountUser(target) if !group.is_member(target)) {
            return Ok(false);
        }
        let original_recipient = is_target_recipient(old_target, &batch.recipient, group);
        let current = if batch.kind == ClaimedWishRemoved {
            None
        } else {
            self.presents
                .find_by_id(id)
                .await?
                .filter(|wish| wish.group_id == group.id)
                .map(|wish| CurrentWish {
                    recipient: is_present_recipient(&wish, &batch.recipient, group),
                    same_target: wish.effective_target() == *old_target,
                    claimed: wish.claimed_by.is_some(),
                })
        };
        Ok(batch.kind.includes_wish(original_recipient, current))
    }

    /// Only confirmed delivery or a deliberate eligibility cancellation returns
    /// success. Storage errors, provider failures and throttling retain the record.
    async fn deliver_grouped(&self, batch: &MailBatch) -> Result<(), DomainError> {
        let guard = self.group_lock.read_lock(&batch.group).await;
        let Some(group) = self.groups.find_by_id(&batch.group).await? else {
            return Ok(());
        };
        if !group.is_member(&batch.recipient) {
            return Ok(());
        }
        let mut actors = HashSet::new();
        let mut count = 0;
        for event in &batch.events {
            if self.still_visible(batch, event, &group).await? {
                actors.insert(event.actor.clone());
                count = pending_count(count, event.count).ok_or_else(|| {
                    DomainError::StorageError("invalid mail summary count".into())
                })?;
            }
        }
        if count == 0 {
            return Ok(());
        }
        let Some(user) = self.users.find_by_id(&batch.recipient).await? else {
            return Ok(());
        };
        let Some(email) = resolve_member_email(&user) else {
            return Ok(());
        };
        let prefs = self.get_preferences(&batch.recipient).await?;
        if !should_deliver_auto_mail(&prefs, batch.kind) {
            return Ok(());
        }
        {
            let pending = self.queue.pending.lock().await;
            let Some(entry) = pending.entries.get(&batch.id) else {
                return Ok(());
            };
            if entry.batch != *batch {
                return Err(DomainError::Conflict(
                    "pending recipients changed during delivery".into(),
                ));
            }
        }
        if !self.try_consume_auto_rate_limit(&actors).await {
            return Err(DomainError::RateLimited(
                "automatic email quota reached".into(),
            ));
        }
        drop(guard);
        let rendered = render_grouped_email(
            &user.name,
            &group.name,
            batch.kind,
            count,
            &self.app_public_url,
        );
        if !self
            .send_auto_email(
                batch.id.clone(),
                &batch.recipient,
                &group,
                batch.kind,
                email,
                user.name,
                rendered,
            )
            .await
        {
            return Err(DomainError::ExternalServiceError(
                "grouped email delivery failed".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entities::MailGrouping;

    #[test]
    fn only_routine_automatic_mail_is_groupable() {
        use MailEventKind::*;
        for kind in [
            CircleInvite,
            ShoppingListSummary,
            WishlistReminder,
            TestEmail,
            MemberJoined,
            WishAdded,
            ClaimedWishEdited,
            ClaimedWishRemoved,
            ClaimReleased,
            GroupDeleted,
        ] {
            let frequent = matches!(kind, MemberJoined | WishAdded | ClaimReleased);
            let buyer = matches!(kind, ClaimedWishEdited | ClaimedWishRemoved);
            assert!(!MailGrouping::Immediate.groups(kind));
            assert_eq!(MailGrouping::default().groups(kind), frequent);
            assert_eq!(MailGrouping::All.groups(kind), frequent || buyer);
        }
    }

    fn batch(id: &str, deadline: DateTime<Utc>) -> MailBatch {
        MailBatch {
            id: id.into(),
            recipient: "alice".into(),
            group: "family".into(),
            kind: MailEventKind::MemberJoined,
            deadline,
            sealed: false,
            events: vec![PendingMailEvent {
                actor: "bob".into(),
                wish: None,
                count: 2,
            }],
        }
    }

    #[test]
    fn recovery_preserves_the_deadline_and_never_extends_a_closed_window() {
        let start = Utc::now();
        let first = batch("first", start + WINDOW);
        let mut pending = Pending::default();
        pending.restore(first.clone()).unwrap();
        let now = start + Duration::from_secs(299);
        let open = |pending: &Pending, time| {
            pending
                .open(&first.recipient, &first.group, first.kind, time)
                .map(|b| b.id.clone())
        };
        assert_eq!(open(&pending, now), Some(first.id.clone()));
        assert_eq!(remaining_delay(&first, now), Duration::from_secs(1));
        assert_eq!(open(&pending, first.deadline), None);
        assert_eq!(remaining_delay(&first, first.deadline), Duration::ZERO);

        let mut sealed = batch("sealed", first.deadline + WINDOW);
        sealed.sealed = true;
        assert_eq!(remaining_delay(&sealed, now), Duration::ZERO);
        pending.restore(sealed).unwrap();
        assert_eq!(open(&pending, first.deadline), None);
        pending
            .restore(batch("next", first.deadline + WINDOW))
            .unwrap();
        pending.remove(&first.id);
        pending.remove(&first.id);
        assert_eq!(pending.count, 4);
        assert_eq!(open(&pending, first.deadline), Some("next".into()));
    }

    #[test]
    fn recovery_rejects_malformed_or_excess_work_without_evicting_batches() {
        let now = Utc::now();
        let mut pending = Pending::default();
        let mut full = batch("full", now);
        full.events[0].count = MAX_PENDING_MAIL_EVENTS;
        pending.restore(full.clone()).unwrap();
        assert!(pending.restore(batch("over", now)).is_err());
        assert_eq!(pending.count, MAX_PENDING_MAIL_EVENTS);
        pending.remove(&full.id);
        let mut malformed = batch("bad", now);
        malformed.events[0].count = usize::MAX;
        assert!(pending.restore(malformed).is_err());
        let mut manual = batch("manual", now);
        manual.kind = MailEventKind::TestEmail;
        assert!(pending.restore(manual).is_err());
        assert_eq!(pending.count, 0);
        for i in 0..MAX_MAIL_BATCHES {
            pending.restore(batch(&format!("id-{i}"), now)).unwrap();
        }
        assert!(pending.restore(batch("overflow", now)).is_err());
        pending.remove(&"id-0".into());
        pending.restore(batch("recovered", now)).unwrap();
    }
}
