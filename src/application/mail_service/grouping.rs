//! Best-effort automatic mail. Only identifiers enter the queue, never addresses,
//! rendered messages, or snapshots of wish details and buyer lists.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep_until};

use super::MailService;
use crate::domain::entities::{Group, MailEventKind, MailPreferences, Present, RecipientTarget};
use crate::domain::ids::{GroupId, PresentId, UserId};
use crate::domain::mail_templates::render_grouped_email;
use crate::domain::rules::{
    is_present_recipient, is_target_recipient, resolve_member_email, should_deliver_auto_mail,
};

const MAX_BUCKETS: usize = 2048;
const MAX_EVENTS: usize = 65_536;
const WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Key {
    recipient: UserId,
    group: GroupId,
    kind: MailEventKind,
}

#[derive(Eq, Hash, PartialEq)]
struct Event {
    actor: UserId,
    wish: Option<(PresentId, RecipientTarget)>,
}

// Coalesce repeated edits by the same actor without losing their multiplicity.
// A burst of edits then requires only one storage read per distinct event.
type Events = HashMap<Event, usize>;

struct Batch {
    deadline: Instant,
    events: Events,
}

#[derive(Default)]
struct Pending {
    // A provider backlog can leave expired windows waiting for delivery slots.
    // They remain bounded and cancellable, separate from the next window.
    buckets: HashMap<Key, Vec<Batch>>,
    windows: usize,
    count: usize,
}

impl Pending {
    /// Returns a deadline only when the caller must start a new timer.
    fn push(&mut self, key: &Key, event: Event) -> Option<Instant> {
        let now = Instant::now();
        let open = self
            .buckets
            .get_mut(key)
            .and_then(|b| b.last_mut())
            .filter(|b| b.deadline > now);
        if self.count >= MAX_EVENTS || (open.is_none() && self.windows >= MAX_BUCKETS) {
            tracing::warn!(
                event = key.kind.as_str(),
                "automatic email queue full, dropping event"
            );
            return None;
        }
        self.count += 1;
        if let Some(batch) = open {
            *batch.events.entry(event).or_default() += 1;
            return None;
        }
        let deadline = now + WINDOW;
        self.buckets.entry(key.clone()).or_default().push(Batch {
            deadline,
            events: HashMap::from([(event, 1)]),
        });
        self.windows += 1;
        Some(deadline)
    }

    fn take(&mut self, key: &Key, deadline: Instant) -> Events {
        let Some(batches) = self.buckets.get_mut(key) else {
            return Events::new();
        };
        let Some(index) = batches.iter().position(|b| b.deadline == deadline) else {
            return Events::new();
        };
        let events = batches.remove(index).events;
        if batches.is_empty() {
            self.buckets.remove(key);
        }
        self.windows -= 1;
        self.count -= events.values().sum::<usize>();
        events
    }
}

pub(super) struct MailQueue {
    pending: Mutex<Pending>,
    flush: watch::Sender<()>,
    deliveries: Semaphore,
}

impl Default for MailQueue {
    fn default() -> Self {
        Self {
            pending: Mutex::default(),
            flush: watch::Sender::new(()),
            deliveries: Semaphore::new(8),
        }
    }
}

impl MailQueue {
    pub(super) fn discard_muted(&self, prefs: &MailPreferences) {
        let mut pending = self.pending.lock().unwrap();
        let Pending { buckets, count, .. } = &mut *pending;
        // Leave the timer in place so it cannot consume a later bucket.
        for (key, batches) in buckets {
            if key.recipient == prefs.user_id && !should_deliver_auto_mail(prefs, key.kind) {
                for batch in batches {
                    *count -= batch.events.values().sum::<usize>();
                    batch.events = Events::new();
                }
            }
        }
    }
}

async fn wait_for_window(deadline: Instant, flush: &mut watch::Receiver<()>) {
    tokio::select! {
        _ = sleep_until(deadline) => (),
        _ = flush.changed() => (),
    }
}

impl MailService {
    /// After recipient selection and address validation, queue grouped events
    /// and return true only for immediate, opted-in notifications.
    pub(super) async fn should_send_now(
        self: &Arc<Self>,
        group: &Group,
        recipient: &UserId,
        actor: &UserId,
        kind: MailEventKind,
        present: Option<&Present>,
    ) -> bool {
        // An opt-out cannot discard this user's pending mail between reading
        // their preferences and inserting an event based on the old settings.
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

        let key = Key {
            recipient: recipient.clone(),
            group: group.id.clone(),
            kind,
        };
        let event = Event {
            actor: actor.clone(),
            wish: present.map(|p| (p.id.clone(), p.effective_target())),
        };
        if let Some(deadline) = self.queue.pending.lock().unwrap().push(&key, event) {
            let service = Arc::clone(self);
            let mut flush = self.queue.flush.subscribe();
            tokio::spawn(async move {
                wait_for_window(deadline, &mut flush).await;
                let _permit = service.queue.deliveries.acquire().await.unwrap();
                let events = service.queue.pending.lock().unwrap().take(&key, deadline);
                if !events.is_empty() {
                    service.deliver_grouped(&key, events).await;
                }
                drop(flush);
            });
        }
        false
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

    async fn still_visible(&self, key: &Key, event: &Event, group: &Group) -> bool {
        use MailEventKind::*;
        if event.actor == key.recipient || !group.is_member(&event.actor) {
            return false;
        }
        let Some((id, old_target)) = &event.wish else {
            return key.kind == MemberJoined && group.created_by == key.recipient;
        };
        // For removal only the buyer selection at mutation time and the old
        // target survive. Recheck subgroup membership even for a deleted wish.
        if key.kind != WishAdded && is_target_recipient(old_target, &key.recipient, group) {
            return false;
        }
        if key.kind == ClaimedWishRemoved {
            return true;
        }
        let Ok(Some(wish)) = self.presents.find_by_id(id).await else {
            return false;
        };
        if wish.group_id != group.id {
            return false;
        }
        match key.kind {
            // Neither presence nor count of wishlist updates depends on claim state.
            WishAdded => true,
            ClaimReleased => wish.claimed_by.is_none() && wish.effective_target() == *old_target,
            ClaimedWishEdited => !is_present_recipient(&wish, &key.recipient, group),
            _ => false,
        }
    }

    async fn deliver_grouped(&self, key: &Key, events: Events) {
        let guard = self.group_lock.read_lock(&key.group).await;
        let Ok(Some(group)) = self.groups.find_by_id(&key.group).await else {
            return;
        };
        if !group.is_member(&key.recipient) {
            return;
        }
        let mut counts = HashMap::new();
        for (event, n) in events {
            if self.still_visible(key, &event, &group).await {
                *counts.entry(event.actor).or_insert(0usize) += n;
            }
        }
        if counts.is_empty() {
            return;
        }
        let Ok(Some(user)) = self.users.find_by_id(&key.recipient).await else {
            return;
        };
        let Some(email) = resolve_member_email(&user) else {
            return;
        };
        let Ok(prefs) = self.get_preferences(&key.recipient).await else {
            return;
        };
        if !should_deliver_auto_mail(&prefs, key.kind) {
            return;
        }
        // Charge each contributing actor once per delivery, excluding only the
        // throttled actor's events from a mixed summary.
        let mut count = 0;
        for (actor, n) in counts {
            if self.try_consume_auto_rate_limit(&actor).await {
                count += n;
            }
        }
        drop(guard);
        if count == 0 {
            return;
        }
        let rendered = render_grouped_email(
            &user.name,
            &group.name,
            key.kind,
            count,
            &self.app_public_url,
        );
        self.send_auto_email(&key.recipient, &group, key.kind, email, user.name, rendered)
            .await;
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

    fn key() -> Key {
        Key {
            recipient: "alice".into(),
            group: "family".into(),
            kind: MailEventKind::MemberJoined,
        }
    }

    fn joined() -> Event {
        Event {
            actor: "bob".into(),
            wish: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_delivery_does_not_extend_or_replay_a_window() {
        let mut pending = Pending::default();
        let start = Instant::now();
        let first = pending.push(&key(), joined()).unwrap();
        assert_eq!(first, start + Duration::from_secs(300));
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(pending.push(&key(), joined()).is_none());
        let (_tx, mut rx) = watch::channel(());
        wait_for_window(first, &mut rx).await;
        assert_eq!(Instant::now(), first);

        // A new event arrives while the previous batch waits for a permit.
        let second = pending.push(&key(), joined()).unwrap();
        assert_eq!((pending.count, pending.windows), (3, 2));
        assert_eq!(pending.take(&key(), first)[&joined()], 2);
        assert!(pending.take(&key(), first).is_empty());
        assert_eq!(pending.take(&key(), second)[&joined()], 1);
        assert_eq!((pending.count, pending.windows), (0, 0));
        assert!(pending.buckets.is_empty());
    }

    #[test]
    fn queue_rejects_overflow_and_recovers_capacity() {
        let mut pending = Pending::default();
        let first = pending.push(&key(), joined()).unwrap();
        for i in 1..MAX_BUCKETS {
            let other = Key {
                group: GroupId::new(format!("other-{i}")),
                ..key()
            };
            assert!(pending.push(&other, joined()).is_some());
        }
        let extra = Key {
            recipient: "carol".into(),
            ..key()
        };
        assert!(pending.push(&extra, joined()).is_none());
        for _ in MAX_BUCKETS..=MAX_EVENTS {
            pending.push(&key(), joined());
        }
        assert_eq!(pending.count, MAX_EVENTS);
        assert_eq!(
            pending.take(&key(), first)[&joined()],
            MAX_EVENTS - MAX_BUCKETS + 1
        );
        assert!(pending.push(&extra, joined()).is_some());
    }
}
