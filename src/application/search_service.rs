//! Application use-case service for Surprise-Shield-safe Global & Faceted Search.
//!
//! STRUCTURAL PRIVACY INVARIANT:
//! `SearchService` intentionally holds ZERO reference to `BudgetRepository` or
//! `MailActivityRepository`, making budget or private mail-log disclosure
//! structurally impossible at compile time.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::application::ports::{GroupLock, GroupRepository, PresentRepository, UserRepository};
use crate::domain::entities::{Group, Present, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{GroupId, UserId};
use crate::domain::rules::is_present_recipient;
use crate::domain::search::{
    GlobalSearchView, SearchQuery, SearchSnapshotGroup, execute_global_search,
};

const DEFAULT_MAX_REQUESTS_PER_WINDOW: usize = 120;
const DEFAULT_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_RATE_LIMIT_USERS: usize = 1024;

pub struct SearchService {
    groups: Arc<dyn GroupRepository>,
    presents: Arc<dyn PresentRepository>,
    users: Arc<dyn UserRepository>,
    group_lock: Arc<dyn GroupLock>,
    rate_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    max_requests_per_window: usize,
    rate_window: Duration,
}

impl SearchService {
    pub fn new(
        groups: Arc<dyn GroupRepository>,
        presents: Arc<dyn PresentRepository>,
        users: Arc<dyn UserRepository>,
        group_lock: Arc<dyn GroupLock>,
    ) -> Self {
        Self {
            groups,
            presents,
            users,
            group_lock,
            rate_windows: Mutex::new(HashMap::new()),
            max_requests_per_window: DEFAULT_MAX_REQUESTS_PER_WINDOW,
            rate_window: DEFAULT_RATE_WINDOW,
        }
    }

    pub fn with_rate_limit(mut self, max_requests_per_window: usize, rate_window: Duration) -> Self {
        self.max_requests_per_window = max_requests_per_window.max(1);
        self.rate_window = rate_window;
        self
    }

    fn enforce_rate_limit(&self, actor: &UserId) -> Result<(), DomainError> {
        let now = Instant::now();
        let mut map = self
            .rate_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS && !map.contains_key(actor.as_str()) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= self.rate_window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_RATE_LIMIT_USERS
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        let entry = map.entry(actor.as_str().to_owned()).or_default();
        while let Some(&front) = entry.front() {
            if now.saturating_duration_since(front) >= self.rate_window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= self.max_requests_per_window {
            return Err(DomainError::RateLimited(
                "Too many search requests; please wait a moment and try again.".to_owned(),
            ));
        }
        entry.push_back(now);
        Ok(())
    }

    /// Executes a Surprise-Shield-safe global faceted search across all circles
    /// `actor` belongs to (or a single authorized circle when `query.group_id` is set).
    ///
    /// Uniform oracle defense: malformed, non-existent, or unauthorized `query.group_id`
    /// values all return identical `DomainError::NotFound`.
    pub async fn search(
        &self,
        actor: &UserId,
        query: &SearchQuery,
    ) -> Result<GlobalSearchView, DomainError> {
        self.enforce_rate_limit(actor)?;

        // Pre-validate group_id format without leaking existence.
        if let Some(ref gid) = query.group_id
            && !gid.is_valid()
        {
            return Err(DomainError::NotFound);
        }

        // 1. Unlocked discovery pass (single groups/ scan)
        let discovered = self.groups.list_for_user(actor).await?;
        if let Some(ref target_gid) = query.group_id
            && !discovered.iter().any(|g| &g.id == target_gid)
        {
            return Err(DomainError::NotFound);
        }

        if discovered.is_empty() {
            let empty_users: HashMap<UserId, User> = HashMap::new();
            return Ok(execute_global_search(&[], actor, &empty_users, query));
        }

        // Strict deterministic ascending GroupId ordering prevents deadlocks across concurrent searches.
        let locked_ids: Vec<GroupId> = discovered
            .iter()
            .map(|g| g.id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        // 2. Deadlock-free consistent snapshot of Groups + Presents under sorted GroupLocks.
        let (authorized_groups, all_presents): (Vec<Group>, Vec<Present>) = {
            let mut guards = Vec::with_capacity(locked_ids.len());
            for gid in &locked_ids {
                guards.push(self.group_lock.lock(gid).await);
            }
            let locked_set: HashSet<GroupId> = locked_ids.iter().cloned().collect();

            let authorized_groups: Vec<Group> = self
                .groups
                .list_for_user(actor)
                .await?
                .into_iter()
                .filter(|g| locked_set.contains(&g.id) && g.is_member(actor))
                .collect();

            if let Some(ref target_gid) = query.group_id
                && !authorized_groups.iter().any(|g| &g.id == target_gid)
            {
                return Err(DomainError::NotFound);
            }

            let active_group_ids: HashSet<GroupId> =
                authorized_groups.iter().map(|g| g.id.clone()).collect();
            let presents = self.presents.list_by_groups(&active_group_ids).await?;
            (authorized_groups, presents)
        }; // All GroupLockGuards released immediately before user lookup & CPU scoring.

        // 3. Partition presents by group_id
        let mut presents_by_group: HashMap<GroupId, Vec<Present>> = HashMap::new();
        for p in all_presents {
            presents_by_group
                .entry(p.group_id.clone())
                .or_default()
                .push(p);
        }

        // 4. Side-channel-free batched user hydration:
        //    NEVER inspect `present.claimed_by` on shielded wishes (`is_present_recipient == true`).
        let mut needed_user_ids: BTreeSet<UserId> = BTreeSet::new();
        for group in &authorized_groups {
            for uid in &group.member_ids {
                needed_user_ids.insert(uid.clone());
            }
            if let Some(group_presents) = presents_by_group.get(&group.id) {
                for present in group_presents {
                    if !is_present_recipient(present, actor, group)
                        && let Some(ref claimer_id) = present.claimed_by
                    {
                        needed_user_ids.insert(claimer_id.clone());
                    }
                }
            }
        }

        let users_map: HashMap<UserId, User> = if needed_user_ids.is_empty() {
            HashMap::new()
        } else {
            let ids_vec: Vec<UserId> = needed_user_ids.into_iter().collect();
            self.users
                .find_many_by_ids(&ids_vec)
                .await?
                .into_iter()
                .map(|u| (u.id.clone(), u))
                .collect()
        };

        // 5. Execute pure Surprise-Shield-safe domain search & facet aggregation
        let empty_slice: &[Present] = &[];
        let snapshots: Vec<SearchSnapshotGroup<'_>> = authorized_groups
            .iter()
            .map(|group| SearchSnapshotGroup {
                group,
                presents: presents_by_group
                    .get(&group.id)
                    .map(Vec::as_slice)
                    .unwrap_or(empty_slice),
            })
            .collect();

        Ok(execute_global_search(&snapshots, actor, &users_map, query))
    }
}
