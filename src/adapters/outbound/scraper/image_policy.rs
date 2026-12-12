//! One-pass selection shared by the scraper and the Verus proofs.
//! The caller resolves and checks image URLs before passing them here.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Score zero means no usable URL has been found yet.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(super) struct BestImage {
    score: u32,
    url: Option<String>,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl View for BestImage {
        type V = (u32, Option<String>);

        closed spec fn view(&self) -> Self::V {
            (self.score, self.url)
        }
    }

    pub open spec fn next(current: (u32, Option<String>), score: u32, url: Option<String>)
        -> (u32, Option<String>)
    {
        if score > current.0 && url.is_some() { (score, url) } else { current }
    }

    pub open spec fn priority(tier: u8, secure: bool) -> u32 {
        if tier == 0 { 0 } else { (tier * 2 + if secure { 1int } else { 0int }) as u32 }
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(score => ensures
    score == priority(tier, secure)
))]
pub(super) fn rank(tier: u8, secure: bool) -> u32 {
    if tier == 0 {
        0
    } else {
        tier as u32 * 2 + if secure { 1 } else { 0 }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl BestImage {
    /// Theorem 81. A skipped source cannot change the selected URL, even
    /// if its best possible photo later turns out to be HTTPS.
    #[cfg_attr(verus_keep_ghost, verus_spec(process => ensures
        process == (priority(tier, true) > self@.0),
        !process ==> forall|t: u8, secure: bool, url: Option<String>|
            t <= tier ==> #[trigger] next(self@, priority(t, secure), url) == self@
    ))]
    pub(super) fn could_improve(&self, tier: u8) -> bool {
        rank(tier, true) > self.score
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
        result@ == (0u32, None)
    ))]
    pub(super) fn new() -> Self {
        Self {
            score: 0,
            url: None,
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(score => ensures
        score == self@.0
    ))]
    pub(super) fn score(&self) -> u32 {
        self.score
    }

    /// Theorem 79. Only a strictly better, accepted URL changes the winner.
    /// A rejected URL (None) cannot preempt a lower-scoring fallback.
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self)@ == next(old(self)@, score, url)
    ))]
    pub(super) fn consider(&mut self, score: u32, url: Option<String>) {
        if score > self.score && url.is_some() {
            self.score = score;
            self.url = url;
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
        result == self@.1
    ))]
    pub(super) fn into_url(self) -> Option<String> {
        self.url
    }
}
