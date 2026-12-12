//! Shared by the server and the Verus protocol proof. Only the contracts and
//! serialization derives differ between builds. Both execute the same policy.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Delivery cadence is independent of the master switch and category opt-outs.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(
    not(verus_keep_ghost),
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum MailGrouping {
    Immediate,
    #[default]
    Smart,
    All,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(verus_keep_ghost),
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum MailEventKind {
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
}

impl MailGrouping {
    /// Theorem 71. Manual sends and closure always bypass grouping.
    #[cfg_attr(verus_keep_ghost, verus_spec(grouped => ensures
        grouped == ((self != Self::Immediate && (
            kind == MailEventKind::WishAdded || kind == MailEventKind::ClaimReleased
            || kind == MailEventKind::MemberJoined))
            || (self == Self::All && (
                kind == MailEventKind::ClaimedWishEdited || kind == MailEventKind::ClaimedWishRemoved)))
    ))]
    pub fn groups(self, kind: MailEventKind) -> bool {
        use MailEventKind::*;
        match kind {
            MemberJoined | WishAdded | ClaimReleased => !matches!(self, Self::Immediate),
            ClaimedWishEdited | ClaimedWishRemoved => matches!(self, Self::All),
            CircleInvite | ShoppingListSummary | WishlistReminder | TestEmail | GroupDeleted => {
                false
            }
        }
    }
}

/// A current wish in the same circle. Absence also covers a staged wish whose
/// creation never committed. Storage errors must be retried before this check.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct CurrentWish {
    pub recipient: bool,
    pub same_target: bool,
    pub claimed: bool,
}

// The digest proof uses this same contract on a fresh circle snapshot.
#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn visible_wish(
        kind: MailEventKind, original_recipient: bool, current: Option<CurrentWish>,
    ) -> bool {
        match kind {
            MailEventKind::WishAdded => current.is_some(),
            MailEventKind::ClaimedWishRemoved => !original_recipient,
            MailEventKind::ClaimedWishEdited => !original_recipient && current.is_some()
                && !current.unwrap().recipient,
            MailEventKind::ClaimReleased => !original_recipient && current.is_some()
                && !current.unwrap().recipient && current.unwrap().same_target && !current.unwrap().claimed,
            _ => false,
        }
    }
}

impl MailEventKind {
    /// Apply the wish-specific rules after checking membership and preferences.
    #[cfg_attr(verus_keep_ghost, verus_spec(visible => ensures
        visible == visible_wish(self, original_recipient, current)
    ))]
    pub(crate) fn includes_wish(
        self,
        original_recipient: bool,
        current: Option<CurrentWish>,
    ) -> bool {
        if matches!(self, Self::WishAdded) {
            return current.is_some();
        }
        if original_recipient {
            return false;
        }
        match (self, current) {
            (Self::ClaimedWishRemoved, _) => true,
            (Self::ClaimedWishEdited, Some(wish)) => !wish.recipient,
            (Self::ClaimReleased, Some(wish)) => {
                wish.same_target && !wish.claimed && !wish.recipient
            }
            _ => false,
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PENDING_MAIL_EVENTS: usize = 65_536;

/// Count compressed occurrences without overflow, including on corrupt input.
#[cfg_attr(verus_keep_ghost, verus_spec(next => ensures
    next.is_some() == (added > 0 && total + added <= MAX_PENDING_MAIL_EVENTS),
    next.is_some() ==> next.unwrap() == total + added
))]
pub(crate) fn pending_count(total: usize, added: usize) -> Option<usize> {
    if added == 0 || total > MAX_PENDING_MAIL_EVENTS || added > MAX_PENDING_MAIL_EVENTS - total {
        None
    } else {
        Some(total + added)
    }
}
