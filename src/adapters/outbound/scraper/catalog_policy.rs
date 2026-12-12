//! Catalog lookup and price freshness rules shared with the Verus proofs.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Theorem 82. The caller supplies the listing keys. Only the canonical key
/// and an explicitly provided alias can identify this listing.
#[cfg_attr(verus_keep_ghost, verus_spec(hit => ensures
    hit <==> (key@ == canonical@ || (alias.is_some() && key@ == alias.unwrap()@))
))]
pub(super) fn matches_listing(key: &str, canonical: &str, alias: Option<&str>) -> bool {
    key == canonical || alias == Some(key)
}

/// Theorem 83. A price is current on its UTC check day and the next six
/// days. Widen both ordinals before subtraction to cover every pair of i32s.
#[cfg_attr(verus_keep_ghost, verus_spec(recent => ensures
    recent <==> (0 <= today - checked < 7)
))]
pub(super) fn price_is_recent(today: i32, checked: i32) -> bool {
    let age = today as i64 - checked as i64;
    (0..7).contains(&age)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_keys_are_exact() {
        let canonical = "/products/café";
        let alias = "/p/42";
        assert!(matches_listing(canonical, canonical, None));
        assert!(matches_listing(alias, canonical, Some(alias)));
        assert!(!matches_listing(alias, canonical, None));
        for other in ["/p/420", "/products/Café", "/products/café/"] {
            assert!(!matches_listing(other, canonical, Some(alias)));
        }
    }

    #[test]
    fn price_age_has_two_boundaries_and_never_wraps() {
        assert!(price_is_recent(0, 0));
        assert!(price_is_recent(0, -6));
        assert!(!price_is_recent(0, -7));
        assert!(!price_is_recent(0, 1));
        assert!(!price_is_recent(i32::MIN, i32::MAX));
        assert!(!price_is_recent(i32::MAX, i32::MIN));
    }
}
