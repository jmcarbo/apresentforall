//! Pure, Surprise-Shield-safe global and faceted search engine.
//!
//! Strict Hexagonal Domain invariants:
//! - Zero framework, async, network, regex, or filesystem dependencies.
//! - Two-stage pipeline guaranteeing **observational non-interference** for
//!   recipient-blind wishes (`is_present_recipient == true`, covering both
//!   personal `AccountUser` wishes and co-member `Subgroup` wishes):
//!   1. Stage 1 (`project_search_candidates`) checks `is_present_recipient` FIRST.
//!      For shielded wishes, it emits `SearchEntityKind::MyWish` with
//!      `claim_info = None` and NEVER inspects `claimed_by`, `claimed_at`,
//!      `purchased`, or `group.admin_reveal_own_claims`.
//!   2. Stage 2 (`execute_global_search`) runs matching, scoring, filtering,
//!      disjunctive facet counting, sorting, grouping, and truncation exclusively
//!      over the projected candidates.
//! - Fail-closed on dangling targets (deleted subgroup, managed person, or departed member).
//! - COPPA & GDPR Art. 5(1)(c) data minimization: emails, `google_sub`, `invite_code`,
//!   and private budgets are never indexed or serialized on search wire payloads.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::entities::{AvatarSource, Group, Present, RecipientTarget, User};
use crate::domain::errors::DomainError;
use crate::domain::ids::{AvatarId, GroupId, UserId};
use crate::domain::rules::is_present_recipient;

/// Maximum raw UTF-8 byte length accepted for `q` before trimming/normalization.
pub const SEARCH_MAX_RAW_QUERY_BYTES: usize = 1024;
/// Maximum byte length accepted for individual non-`q`, non-`group_id` filter query parameters.
pub const SEARCH_MAX_FILTER_PARAM_BYTES: usize = 128;
/// Maximum trimmed Unicode scalar length accepted for `q` (synced with Verus Theorem 53).
pub const SEARCH_MAX_QUERY_LEN: usize = 200;
/// Maximum deduplicated whitespace/punctuation tokens accepted in `q` (synced with Verus Theorem 53).
pub const SEARCH_MAX_TOKENS: usize = 10;
/// Default page/result limit for `GET /api/search` (synced with Verus Theorem 53).
pub const SEARCH_DEFAULT_LIMIT: usize = 40;
/// Maximum allowed `limit` for `GET /api/search` (synced with Verus Theorem 53).
pub const SEARCH_MAX_LIMIT: usize = 100;

/// Disjoint entity partition across all searchable objects in a user's circles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEntityKind {
    MyWish,
    OtherWish,
    Buying,
    Person,
    Subgroup,
    Group,
}

impl SearchEntityKind {
    pub const ALL: [Self; 6] = [
        Self::MyWish,
        Self::OtherWish,
        Self::Buying,
        Self::Person,
        Self::Subgroup,
        Self::Group,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MyWish => "my_wish",
            Self::OtherWish => "other_wish",
            Self::Buying => "buying",
            Self::Person => "person",
            Self::Subgroup => "subgroup",
            Self::Group => "group",
        }
    }

    pub const fn default_label(self) -> &'static str {
        match self {
            Self::MyWish => "My Wishes",
            Self::OtherWish => "Wishes (Others)",
            Self::Buying => "Shopping List",
            Self::Person => "People",
            Self::Subgroup => "Families",
            Self::Group => "Circles",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::OtherWish => 0,
            Self::MyWish => 1,
            Self::Buying => 2,
            Self::Person => 3,
            Self::Subgroup => 4,
            Self::Group => 5,
        }
    }

    pub const fn is_wish(self) -> bool {
        matches!(self, Self::MyWish | Self::OtherWish | Self::Buying)
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "my_wish" => Some(Self::MyWish),
            "other_wish" | "others_wish" => Some(Self::OtherWish),
            "buying" => Some(Self::Buying),
            "person" => Some(Self::Person),
            "subgroup" | "family" => Some(Self::Subgroup),
            "group" | "circle" => Some(Self::Group),
            _ => None,
        }
    }
}

/// Disjoint 4-state claim/purchase status strictly for non-recipient wishes (`OtherWish | Buying`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchClaimStatus {
    Available,
    ClaimedByMe,
    ClaimedByOther,
    Purchased,
}

impl SearchClaimStatus {
    pub const ALL: [Self; 4] = [
        Self::Available,
        Self::ClaimedByMe,
        Self::ClaimedByOther,
        Self::Purchased,
    ];
}

/// User-supplied wish status filter for `GET /api/search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStatusFilter {
    #[default]
    All,
    Available,
    ClaimedByMe,
    ClaimedByOther,
    Purchased,
}

impl SearchStatusFilter {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "any" => Some(Self::All),
            "available" => Some(Self::Available),
            "claimed_by_me" => Some(Self::ClaimedByMe),
            "claimed_by_other" | "claimed_by_others" => Some(Self::ClaimedByOther),
            "purchased" => Some(Self::Purchased),
            _ => None,
        }
    }

    pub const fn matches(self, status: SearchClaimStatus) -> bool {
        match self {
            Self::All => true,
            Self::Available => matches!(status, SearchClaimStatus::Available),
            Self::ClaimedByMe => matches!(status, SearchClaimStatus::ClaimedByMe),
            Self::ClaimedByOther => matches!(status, SearchClaimStatus::ClaimedByOther),
            Self::Purchased => matches!(status, SearchClaimStatus::Purchased),
        }
    }
}

/// Grouping dimension for global search results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchGroupBy {
    #[default]
    None,
    Entity,
    Group,
}

impl SearchGroupBy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "entity" | "entity_type" => Some(Self::Entity),
            "group" | "circle" => Some(Self::Group),
            _ => None,
        }
    }
}

/// Deterministic sort order for global search results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchSort {
    #[default]
    Relevance,
    NameAsc,
    PriceAsc,
    PriceDesc,
    Recent,
}

impl SearchSort {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "relevance" => Some(Self::Relevance),
            "name_asc" => Some(Self::NameAsc),
            "price_asc" => Some(Self::PriceAsc),
            "price_desc" => Some(Self::PriceDesc),
            "recent" => Some(Self::Recent),
            _ => None,
        }
    }
}

/// Target workspace tab hint for one-click deep-link navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchNavigationTab {
    MyWishlist,
    OthersWishlists,
    MyBuying,
    PeopleFamilies,
    GroupStatus,
}

/// Fields that matched a text search query (never includes shielded fields on `MyWish`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMatchedField {
    Title,
    Description,
    TargetName,
    SubgroupName,
    GroupName,
    Url,
    ClaimedByName,
}

/// Inclusive cent-based price facet buckets for wish entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchPriceBucket {
    Unpriced,
    Under25,
    From25To50,
    From50To100,
    Over100,
}

impl SearchPriceBucket {
    pub const ALL: [Self; 5] = [
        Self::Unpriced,
        Self::Under25,
        Self::From25To50,
        Self::From50To100,
        Self::Over100,
    ];

    pub const fn classify(price_cents: Option<u64>) -> Self {
        match price_cents {
            None => Self::Unpriced,
            Some(c) if c < 2500 => Self::Under25,
            Some(c) if c < 5000 => Self::From25To50,
            Some(c) if c < 10_000 => Self::From50To100,
            Some(_) => Self::Over100,
        }
    }

    pub const fn bounds(self) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Unpriced => (None, None),
            Self::Under25 => (Some(0), Some(2499)),
            Self::From25To50 => (Some(2500), Some(4999)),
            Self::From50To100 => (Some(5000), Some(9999)),
            Self::Over100 => (Some(10_000), None),
        }
    }
}

/// Raw unvalidated query parameters passed from an inbound adapter.
#[derive(Debug, Clone, Default)]
pub struct RawSearchQuery {
    pub q: Option<String>,
    pub entity: Option<String>,
    pub group_id: Option<String>,
    pub status: Option<String>,
    pub has_price: Option<String>,
    pub min_price_cents: Option<String>,
    pub max_price_cents: Option<String>,
    pub group_by: Option<String>,
    pub sort: Option<String>,
    pub limit: Option<String>,
}

/// Validated, bounded domain search query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub raw_query: String,
    pub normalized_query: String,
    pub tokens: Vec<String>,
    pub entities: BTreeSet<SearchEntityKind>,
    pub group_id: Option<GroupId>,
    pub status: SearchStatusFilter,
    pub has_price: Option<bool>,
    pub min_price_cents: Option<u64>,
    pub max_price_cents: Option<u64>,
    pub group_by: SearchGroupBy,
    pub sort: SearchSort,
    pub limit: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            raw_query: String::new(),
            normalized_query: String::new(),
            tokens: Vec::new(),
            entities: BTreeSet::new(),
            group_id: None,
            status: SearchStatusFilter::All,
            has_price: None,
            min_price_cents: None,
            max_price_cents: None,
            group_by: SearchGroupBy::None,
            sort: SearchSort::Relevance,
            limit: SEARCH_DEFAULT_LIMIT,
        }
    }
}

impl SearchQuery {
    pub fn has_price_filter(&self) -> bool {
        self.has_price.is_some()
            || self.min_price_cents.is_some()
            || self.max_price_cents.is_some()
    }
}

/// Parses and validates raw search parameters into a bounded `SearchQuery`.
pub fn parse_search_query(raw: RawSearchQuery) -> Result<SearchQuery, DomainError> {
    let raw_query = match raw.q {
        Some(q) => {
            if q.len() > SEARCH_MAX_RAW_QUERY_BYTES {
                return Err(DomainError::ValidationError(format!(
                    "search query exceeds maximum byte length ({SEARCH_MAX_RAW_QUERY_BYTES})"
                )));
            }
            let trimmed = q.trim();
            if trimmed.chars().count() > SEARCH_MAX_QUERY_LEN {
                return Err(DomainError::ValidationError(format!(
                    "search query must be at most {SEARCH_MAX_QUERY_LEN} characters"
                )));
            }
            trimmed.to_owned()
        }
        None => String::new(),
    };

    let normalized_query = normalize_search_text(&raw_query);
    let tokens = tokenize_normalized(&normalized_query);
    if tokens.len() > SEARCH_MAX_TOKENS {
        return Err(DomainError::ValidationError(format!(
            "search query may contain at most {SEARCH_MAX_TOKENS} terms"
        )));
    }

    let mut entities = BTreeSet::new();
    if let Some(ent_raw) = bounded_filter_param(raw.entity.as_deref(), "entity")? {
        let mut saw_all = false;
        for part in ent_raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err(DomainError::ValidationError(
                    "entity filter contains an empty item".to_owned(),
                ));
            }
            if trimmed.eq_ignore_ascii_case("all") {
                saw_all = true;
            } else if let Some(kind) = SearchEntityKind::parse(trimmed) {
                entities.insert(kind);
            } else {
                return Err(DomainError::ValidationError(
                    "invalid entity filter value".to_owned(),
                ));
            }
        }
        if saw_all {
            entities.clear();
        }
    }

    let group_id = raw
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| GroupId::new(s.to_owned()));

    let status = match bounded_filter_param(raw.status.as_deref(), "status")? {
        None => SearchStatusFilter::All,
        Some(s) => SearchStatusFilter::parse(s).ok_or_else(|| {
            DomainError::ValidationError("invalid status filter value".to_owned())
        })?,
    };

    let has_price = match bounded_filter_param(raw.has_price.as_deref(), "has_price")? {
        None => None,
        Some(v) if v.eq_ignore_ascii_case("true") => Some(true),
        Some(v) if v.eq_ignore_ascii_case("false") => Some(false),
        Some(_) => {
            return Err(DomainError::ValidationError(
                "invalid has_price value; expected 'true' or 'false'".to_owned(),
            ));
        }
    };

    let min_price_cents = parse_optional_u64(raw.min_price_cents.as_deref(), "min_price_cents")?;
    let max_price_cents = parse_optional_u64(raw.max_price_cents.as_deref(), "max_price_cents")?;

    if has_price == Some(false) && (min_price_cents.is_some() || max_price_cents.is_some()) {
        return Err(DomainError::ValidationError(
            "has_price=false cannot be combined with min_price_cents or max_price_cents".to_owned(),
        ));
    }
    if let (Some(min_c), Some(max_c)) = (min_price_cents, max_price_cents)
        && min_c > max_c
    {
        return Err(DomainError::ValidationError(
            "min_price_cents must be less than or equal to max_price_cents".to_owned(),
        ));
    }

    let group_by = match bounded_filter_param(raw.group_by.as_deref(), "group_by")? {
        None => SearchGroupBy::None,
        Some(s) => SearchGroupBy::parse(s).ok_or_else(|| {
            DomainError::ValidationError("invalid group_by value".to_owned())
        })?,
    };

    let sort = match bounded_filter_param(raw.sort.as_deref(), "sort")? {
        None => SearchSort::Relevance,
        Some(s) => SearchSort::parse(s)
            .ok_or_else(|| DomainError::ValidationError("invalid sort value".to_owned()))?,
    };

    let limit = match bounded_filter_param(raw.limit.as_deref(), "limit")? {
        None => SEARCH_DEFAULT_LIMIT,
        Some(s) => {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::ValidationError("invalid limit value".to_owned()));
            }
            let parsed: usize = s.parse().map_err(|_| {
                DomainError::ValidationError("invalid limit value".to_owned())
            })?;
            if parsed == 0 || parsed > SEARCH_MAX_LIMIT {
                return Err(DomainError::ValidationError(format!(
                    "limit must be between 1 and {SEARCH_MAX_LIMIT}"
                )));
            }
            parsed
        }
    };

    Ok(SearchQuery {
        raw_query,
        normalized_query,
        tokens,
        entities,
        group_id,
        status,
        has_price,
        min_price_cents,
        max_price_cents,
        group_by,
        sort,
        limit,
    })
}

fn bounded_filter_param<'a>(
    raw: Option<&'a str>,
    field_name: &str,
) -> Result<Option<&'a str>, DomainError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.len() > SEARCH_MAX_FILTER_PARAM_BYTES {
        return Err(DomainError::ValidationError(format!(
            "{field_name} parameter exceeds maximum length"
        )));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed))
    }
}

fn parse_optional_u64(raw: Option<&str>, field_name: &str) -> Result<Option<u64>, DomainError> {
    let Some(s) = bounded_filter_param(raw, field_name)? else {
        return Ok(None);
    };
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::ValidationError(format!("invalid {field_name} value")));
    }
    s.parse::<u64>()
        .map(Some)
        .map_err(|_| DomainError::ValidationError(format!("invalid {field_name} value")))
}

fn is_ignored_search_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06ED}'
            | '\u{0640}'
            | '\u{00AD}'
            | '\u{200C}'..='\u{200F}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn strip_url_boilerplate(raw_url: &str) -> &str {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    without_scheme
        .strip_prefix("www.")
        .or_else(|| without_scheme.strip_prefix("WWW."))
        .unwrap_or(without_scheme)
}

/// Linear-time `O(n)` diacritic/case/punctuation normalizer covering en/es/ca/fr/de/ar.
/// Zero regexes — immune to ReDoS by construction.
pub fn normalize_search_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    let mut prev_was_l = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        // Catalan geminated ela (`l·l` / `L·L`): strip middle dot only when flanked by `l`/`L`.
        if ch == '\u{00B7}' {
            if prev_was_l && matches!(chars.peek(), Some('l' | 'L')) {
                continue;
            }
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            prev_was_l = false;
            continue;
        }

        // Check combining marks both before and after `.to_lowercase()` so multi-char
        // lowercase expansions like `'İ'` (U+0130 -> `'i'` + `'\u{0307}'`) never inject spaces.
        if is_ignored_search_char(ch) {
            continue;
        }

        for lc in ch.to_lowercase() {
            if is_ignored_search_char(lc) {
                continue;
            }
            if let Some(folded) = fold_char(lc) {
                out.push_str(folded);
                prev_space = false;
                prev_was_l = folded == "l";
            } else if lc.is_alphanumeric() {
                out.push(lc);
                prev_space = false;
                prev_was_l = lc == 'l';
            } else if !prev_space {
                out.push(' ');
                prev_space = true;
                prev_was_l = false;
            } else {
                prev_was_l = false;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn fold_char(ch: char) -> Option<&'static str> {
    match ch {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' => Some("a"),
        'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => Some("e"),
        'í' | 'ì' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => Some("i"),
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' | 'ŏ' | 'ő' => Some("o"),
        'ú' | 'ù' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => Some("u"),
        'ñ' | 'ń' | 'ņ' | 'ň' => Some("n"),
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => Some("c"),
        'ý' | 'ÿ' | 'ŷ' => Some("y"),
        'ß' => Some("ss"),
        'æ' => Some("ae"),
        'œ' => Some("oe"),
        'ł' | 'ŀ' => Some("l"),
        'ś' | 'ŝ' | 'ş' | 'š' => Some("s"),
        'ź' | 'ż' | 'ž' => Some("z"),
        'đ' | 'ď' => Some("d"),
        'ğ' => Some("g"),
        'ř' => Some("r"),
        'ť' => Some("t"),
        // Arabic Alef, Teh Marbuta, Alef Maksura, and Waw/Yeh with Hamza (NFC/NFD parity)
        'أ' | 'إ' | 'آ' | 'ٱ' => Some("ا"),
        'ة' => Some("ه"),
        'ى' | 'ئ' => Some("ي"),
        'ؤ' => Some("و"),
        _ => None,
    }
}

fn tokenize_normalized(norm: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in norm.split_ascii_whitespace() {
        if !part.is_empty() && !tokens.iter().any(|t| t == part) {
            tokens.push(part.to_owned());
        }
    }
    tokens
}

/// Snapshot of a single authorized group and its presents captured under `GroupLock`.
#[derive(Debug, Clone)]
pub struct SearchSnapshotGroup<'a> {
    pub group: &'a Group,
    pub presents: &'a [Present],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchNavigationView {
    pub group_id: GroupId,
    pub tab: SearchNavigationTab,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub present_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyAvatarView {
    pub name: String,
    pub avatar_url: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResultItemView {
    pub family_avatars: Vec<FamilyAvatarView>,
    pub result_key: String,
    pub entity_kind: SearchEntityKind,
    pub id: String,
    pub group_id: GroupId,
    pub group_name: String,
    pub currency: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    pub url: Option<String>,
    pub image_url: Option<String>,
    pub avatar_url: Option<String>,
    pub avatar_source: Option<AvatarSource>,
    pub price_cents: Option<u64>,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
    pub subgroup_id: Option<String>,
    pub subgroup_name: Option<String>,
    pub is_minor: Option<bool>,
    pub is_admin: Option<bool>,
    pub is_pending: Option<bool>,
    /// Strictly `None` for `MyWish`, `Group`, `Person`, and `Subgroup`.
    pub claim_status: Option<SearchClaimStatus>,
    /// Strictly `None` for `MyWish`, `Group`, `Person`, and `Subgroup`.
    pub claimed_by_id: Option<UserId>,
    /// Strictly `None` for `MyWish`, `Group`, `Person`, and `Subgroup`.
    pub claimed_by_name: Option<String>,
    /// Strictly `None` for `MyWish`, `Group`, `Person`, and `Subgroup`.
    pub claimed_by_me: Option<bool>,
    /// Strictly `None` for `MyWish`, `Group`, `Person`, and `Subgroup`.
    pub purchased: Option<bool>,
    pub score: u32,
    pub matched_fields: Vec<SearchMatchedField>,
    pub updated_at: DateTime<Utc>,
    pub navigation: SearchNavigationView,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResultGroupView {
    pub key: String,
    pub label: String,
    pub group_id: Option<GroupId>,
    pub entity_kind: Option<SearchEntityKind>,
    pub total_matches: usize,
    pub returned_count: usize,
    pub item_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchEntityFacetView {
    pub entity_kind: SearchEntityKind,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchGroupFacetView {
    pub group_id: GroupId,
    pub group_name: String,
    pub currency: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchStatusFacetView {
    pub status: SearchClaimStatus,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchPriceBucketFacetView {
    pub bucket: SearchPriceBucket,
    pub min_cents: Option<u64>,
    pub max_cents: Option<u64>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFacetsView {
    pub by_entity: Vec<SearchEntityFacetView>,
    pub by_group: Vec<SearchGroupFacetView>,
    pub by_status: Vec<SearchStatusFacetView>,
    pub price_buckets: Vec<SearchPriceBucketFacetView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchAppliedFiltersView {
    pub entities: Vec<SearchEntityKind>,
    pub group_id: Option<GroupId>,
    pub status: SearchStatusFilter,
    pub has_price: Option<bool>,
    pub min_price_cents: Option<u64>,
    pub max_price_cents: Option<u64>,
    pub group_by: SearchGroupBy,
    pub sort: SearchSort,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalSearchView {
    pub query: String,
    pub applied_filters: SearchAppliedFiltersView,
    pub total_matches: usize,
    pub truncated: bool,
    pub results: Vec<SearchResultItemView>,
    pub groups: Vec<SearchResultGroupView>,
    pub facets: SearchFacetsView,
}

#[derive(Debug, Clone)]
struct SearchClaimInfo {
    status: SearchClaimStatus,
    claimed_by_id: Option<UserId>,
    claimed_by_name: Option<String>,
    claimed_by_me: bool,
    purchased: bool,
}

/// Internal projected candidate emitted by Stage 1.
/// For `MyWish`, `claim_info` is unconditionally `None` and `norm_claimed_by_name` is empty.
#[derive(Debug, Clone)]
struct SearchCandidate {
    result_key: String,
    entity_kind: SearchEntityKind,
    id: String,
    group_id: GroupId,
    group_name: String,
    currency: String,
    title: String,
    subtitle: String,
    description: String,
    url: Option<String>,
    image_url: Option<String>,
    avatar_url: Option<String>,
    avatar_source: Option<AvatarSource>,
    price_cents: Option<u64>,
    target_kind: Option<String>,
    target_id: Option<String>,
    target_name: Option<String>,
    subgroup_id: Option<String>,
    subgroup_name: Option<String>,
    is_minor: Option<bool>,
    is_admin: Option<bool>,
    is_pending: Option<bool>,
    claim_info: Option<SearchClaimInfo>,
    updated_at: DateTime<Utc>,
    navigation: SearchNavigationView,
    // Pre-normalized searchable fields
    norm_title: String,
    norm_description: String,
    norm_target_name: String,
    norm_subgroup_name: String,
    norm_group_name: String,
    norm_url: String,
    norm_claimed_by_name: String,
}

/// Stage 1: Projects authorized group snapshots into Surprise-Shield-safe candidates.
///
/// INVARIANT: Whenever `is_present_recipient(present, viewer, group)` is true,
/// `present.claimed_by`, `present.co_buyers`, `present.claimed_at`, `present.purchased`, and
/// `group.admin_reveal_own_claims` are NEVER READ.
fn project_search_candidates(
    snapshots: &[SearchSnapshotGroup<'_>],
    viewer: &UserId,
    users_map: &HashMap<UserId, User>,
) -> (Vec<SearchCandidate>, Vec<(GroupId, String, String)>) {
    let mut candidates = Vec::new();
    let mut authorized_groups_meta: Vec<(GroupId, String, String)> = Vec::new();
    let mut seen_groups: BTreeSet<&GroupId> = BTreeSet::new();

    for snap in snapshots {
        let group = snap.group;
        if !group.is_member(viewer) || !seen_groups.insert(&group.id) {
            continue;
        }

        authorized_groups_meta.push((
            group.id.clone(),
            group.name.clone(),
            group.currency.clone(),
        ));

        let norm_group_name = normalize_search_text(&group.name);

        // Pre-index active entities for fail-closed dangling reference checks
        let mut active_member_ids: BTreeSet<&UserId> = BTreeSet::new();
        let mut active_member_emails: BTreeSet<String> = BTreeSet::new();
        for uid in &group.member_ids {
            active_member_ids.insert(uid);
            if let Some(user) = users_map.get(uid) {
                let norm_email = user.email.trim().to_ascii_lowercase();
                if !norm_email.is_empty() {
                    active_member_emails.insert(norm_email);
                }
            }
        }

        let mut active_subgroups: HashMap<&str, &crate::domain::entities::Subgroup> =
            HashMap::new();
        let mut dedup_subgroups = Vec::new();
        for sg in &group.subgroups {
            if active_subgroups.insert(sg.id.as_str(), sg).is_none() {
                dedup_subgroups.push(sg);
            }
        }

        let mut active_managed: HashMap<&str, &crate::domain::entities::ManagedPerson> =
            HashMap::new();
        let mut dedup_managed = Vec::new();
        for mp in &group.managed_persons {
            if active_managed.insert(mp.id.as_str(), mp).is_none() {
                dedup_managed.push(mp);
            }
        }

        let viewer_subgroup_id = group
            .user_subgroup_id(viewer)
            .filter(|sg_id| active_subgroups.contains_key(sg_id.as_str()));

        // 1. Group / Circle candidate
        candidates.push(SearchCandidate {
            result_key: format!("group:{}", group.id),
            entity_kind: SearchEntityKind::Group,
            id: group.id.as_str().to_owned(),
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            currency: group.currency.clone(),
            title: group.name.clone(),
            subtitle: group.currency.clone(),
            description: group.description.clone(),
            url: None,
            image_url: None,
            avatar_url: None,
            avatar_source: None,
            price_cents: None,
            target_kind: None,
            target_id: None,
            target_name: None,
            subgroup_id: None,
            subgroup_name: None,
            is_minor: None,
            is_admin: Some(group.is_admin(viewer)),
            is_pending: None,
            claim_info: None,
            updated_at: group.created_at,
            navigation: SearchNavigationView {
                group_id: group.id.clone(),
                tab: SearchNavigationTab::GroupStatus,
                target_kind: None,
                target_id: None,
                present_id: None,
            },
            norm_title: norm_group_name.clone(),
            norm_description: normalize_search_text(&group.description),
            norm_target_name: String::new(),
            norm_subgroup_name: String::new(),
            // Avoid double-counting the circle's own name (already scored via `norm_title`).
            norm_group_name: String::new(),
            norm_url: String::new(),
            norm_claimed_by_name: String::new(),
        });

        // 2. Subgroups / Families
        for sg in &dedup_subgroups {
            let is_viewer_sg = viewer_subgroup_id == Some(&sg.id);
            let norm_sg_name = normalize_search_text(&sg.name);
            candidates.push(SearchCandidate {
                result_key: format!("subgroup:{}:{}", group.id, sg.id),
                entity_kind: SearchEntityKind::Subgroup,
                id: sg.id.as_str().to_owned(),
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                currency: group.currency.clone(),
                title: sg.name.clone(),
                subtitle: group.name.clone(),
                description: sg.description.clone(),
                url: None,
                image_url: None,
                avatar_url: sg.effective_avatar_url(),
                avatar_source: Some(sg.avatar_source()),
                price_cents: None,
                target_kind: Some("subgroup".to_owned()),
                target_id: Some(sg.id.as_str().to_owned()),
                target_name: Some(sg.name.clone()),
                subgroup_id: Some(sg.id.as_str().to_owned()),
                subgroup_name: Some(sg.name.clone()),
                is_minor: None,
                is_admin: None,
                is_pending: None,
                claim_info: None,
                updated_at: sg.created_at,
                navigation: SearchNavigationView {
                    group_id: group.id.clone(),
                    tab: if is_viewer_sg {
                        SearchNavigationTab::MyWishlist
                    } else {
                        SearchNavigationTab::OthersWishlists
                    },
                    target_kind: Some("subgroup".to_owned()),
                    target_id: Some(sg.id.as_str().to_owned()),
                    present_id: None,
                },
                norm_title: norm_sg_name,
                norm_description: normalize_search_text(&sg.description),
                // Avoid triple-counting the subgroup's own name (already scored via `norm_title`).
                norm_target_name: String::new(),
                norm_subgroup_name: String::new(),
                norm_group_name: norm_group_name.clone(),
                norm_url: String::new(),
                norm_claimed_by_name: String::new(),
            });
        }

        // 3. People: Signed-in members (deduplicated)
        let mut seen_members: BTreeSet<&UserId> = BTreeSet::new();
        for uid in &group.member_ids {
            if !seen_members.insert(uid) {
                continue;
            }
            let user_opt = users_map.get(uid);
            let name = user_opt
                .map(|u| u.name.clone())
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "Member".to_owned());
            let sg_opt = group
                .user_subgroup_id(uid)
                .and_then(|sid| active_subgroups.get(sid.as_str()).copied());
            let sg_id = sg_opt.map(|s| s.id.as_str().to_owned());
            let sg_name = sg_opt.map(|s| s.name.clone());
            let avatar_url = user_opt
                .map(|u| group.effective_member_avatar_url(u))
                .unwrap_or_else(|| group.member_group_avatar_id(uid).map(AvatarId::public_url));
            let avatar_source = user_opt
                .map(|u| group.effective_member_avatar_source(u))
                .unwrap_or_else(|| {
                    if group.has_member_group_avatar(uid) {
                        AvatarSource::Group
                    } else {
                        AvatarSource::None
                    }
                });

            let norm_name = normalize_search_text(&name);
            let norm_sg = sg_name
                .as_deref()
                .map(normalize_search_text)
                .unwrap_or_default();

            candidates.push(SearchCandidate {
                result_key: format!("member:{}:{}", group.id, uid),
                entity_kind: SearchEntityKind::Person,
                id: uid.as_str().to_owned(),
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                currency: group.currency.clone(),
                title: name.clone(),
                subtitle: sg_name.clone().unwrap_or_else(|| group.name.clone()),
                description: String::new(),
                url: None,
                image_url: None,
                avatar_url,
                avatar_source: Some(avatar_source),
                price_cents: None,
                target_kind: Some("account_user".to_owned()),
                target_id: Some(uid.as_str().to_owned()),
                target_name: Some(name),
                subgroup_id: sg_id,
                subgroup_name: sg_name,
                is_minor: Some(false),
                is_admin: Some(group.is_admin(uid)),
                is_pending: Some(false),
                claim_info: None,
                updated_at: group.created_at,
                navigation: SearchNavigationView {
                    group_id: group.id.clone(),
                    tab: if uid == viewer {
                        SearchNavigationTab::MyWishlist
                    } else {
                        SearchNavigationTab::OthersWishlists
                    },
                    target_kind: Some("account_user".to_owned()),
                    target_id: Some(uid.as_str().to_owned()),
                    present_id: None,
                },
                norm_title: norm_name,
                norm_description: String::new(),
                // Avoid double-counting the person's own name (already scored via `norm_title`).
                norm_target_name: String::new(),
                norm_subgroup_name: norm_sg,
                norm_group_name: norm_group_name.clone(),
                norm_url: String::new(),
                norm_claimed_by_name: String::new(),
            });
        }

        // 4. People: Managed persons (non-login; COPPA minors never index email)
        for mp in &dedup_managed {
            let sg_opt = mp
                .subgroup_id
                .as_ref()
                .and_then(|sid| active_subgroups.get(sid.as_str()).copied());
            let sg_id = sg_opt.map(|s| s.id.as_str().to_owned());
            let sg_name = sg_opt.map(|s| s.name.clone());
            let avatar_url = mp.effective_avatar_url();
            let avatar_source = if mp.has_custom_avatar() {
                AvatarSource::Custom
            } else {
                AvatarSource::None
            };

            let norm_name = normalize_search_text(&mp.name);
            let norm_sg = sg_name
                .as_deref()
                .map(normalize_search_text)
                .unwrap_or_default();

            candidates.push(SearchCandidate {
                result_key: format!("managed_person:{}:{}", group.id, mp.id),
                entity_kind: SearchEntityKind::Person,
                id: mp.id.as_str().to_owned(),
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                currency: group.currency.clone(),
                title: mp.name.clone(),
                subtitle: sg_name.clone().unwrap_or_else(|| group.name.clone()),
                description: mp.notes.clone(),
                url: None,
                image_url: None,
                avatar_url,
                avatar_source: Some(avatar_source),
                price_cents: None,
                target_kind: Some("managed_person".to_owned()),
                target_id: Some(mp.id.as_str().to_owned()),
                target_name: Some(mp.name.clone()),
                subgroup_id: sg_id,
                subgroup_name: sg_name,
                is_minor: Some(mp.is_minor),
                is_admin: Some(false),
                is_pending: Some(false),
                claim_info: None,
                updated_at: mp.created_at,
                navigation: SearchNavigationView {
                    group_id: group.id.clone(),
                    tab: SearchNavigationTab::OthersWishlists,
                    target_kind: Some("managed_person".to_owned()),
                    target_id: Some(mp.id.as_str().to_owned()),
                    present_id: None,
                },
                norm_title: norm_name,
                norm_description: normalize_search_text(&mp.notes),
                // Avoid double-counting the managed person's own name (already scored via `norm_title`).
                norm_target_name: String::new(),
                norm_subgroup_name: norm_sg,
                norm_group_name: norm_group_name.clone(),
                norm_url: String::new(),
                norm_claimed_by_name: String::new(),
            });
        }

        // 5. People: Pending invited members (deduplicated, excluding active member emails)
        let mut seen_pending_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_pending_emails: BTreeSet<String> = BTreeSet::new();
        for pm in &group.pending_members {
            let norm_pm_email = pm.email.trim().to_ascii_lowercase();
            if !seen_pending_ids.insert(pm.id.as_str())
                || active_member_emails.contains(&norm_pm_email)
                || !seen_pending_emails.insert(norm_pm_email)
            {
                continue;
            }
            // Strict GDPR Art. 5(1)(c) data minimization: NEVER read/serialize `pm.email`
            // (not even its local-part) on search payloads when `pm.name` is blank.
            let display_name = if !pm.name.trim().is_empty() {
                pm.name.trim().to_owned()
            } else {
                "Invited member".to_owned()
            };
            let sg_opt = pm
                .subgroup_id
                .as_ref()
                .and_then(|sid| active_subgroups.get(sid.as_str()).copied());
            let sg_id = sg_opt.map(|s| s.id.as_str().to_owned());
            let sg_name = sg_opt.map(|s| s.name.clone());
            let avatar_url = pm.effective_avatar_url();
            let avatar_source = if pm.has_custom_avatar() {
                AvatarSource::Custom
            } else {
                AvatarSource::None
            };

            let norm_name = normalize_search_text(&display_name);
            let norm_sg = sg_name
                .as_deref()
                .map(normalize_search_text)
                .unwrap_or_default();

            candidates.push(SearchCandidate {
                result_key: format!("pending_member:{}:{}", group.id, pm.id),
                entity_kind: SearchEntityKind::Person,
                id: pm.id.as_str().to_owned(),
                group_id: group.id.clone(),
                group_name: group.name.clone(),
                currency: group.currency.clone(),
                title: display_name.clone(),
                subtitle: sg_name.clone().unwrap_or_else(|| group.name.clone()),
                description: String::new(),
                url: None,
                image_url: None,
                avatar_url,
                avatar_source: Some(avatar_source),
                price_cents: None,
                target_kind: Some("pending_member".to_owned()),
                target_id: Some(pm.id.as_str().to_owned()),
                target_name: Some(display_name),
                subgroup_id: sg_id,
                subgroup_name: sg_name,
                is_minor: Some(false),
                is_admin: Some(pm.make_admin),
                is_pending: Some(true),
                claim_info: None,
                updated_at: pm.created_at,
                navigation: SearchNavigationView {
                    group_id: group.id.clone(),
                    tab: SearchNavigationTab::PeopleFamilies,
                    target_kind: Some("pending_member".to_owned()),
                    target_id: Some(pm.id.as_str().to_owned()),
                    present_id: None,
                },
                norm_title: norm_name,
                norm_description: String::new(),
                // Avoid double-counting the pending member's own name (already scored via `norm_title`).
                norm_target_name: String::new(),
                norm_subgroup_name: norm_sg,
                norm_group_name: norm_group_name.clone(),
                norm_url: String::new(),
                norm_claimed_by_name: String::new(),
            });
        }

        // 6. Presents (fail-closed on dangling targets; strict Surprise Shield first!)
        let mut seen_presents: BTreeSet<&str> = BTreeSet::new();
        for present in snap.presents {
            if present.group_id != group.id || !seen_presents.insert(present.id.as_str()) {
                continue;
            }

            let target = present.effective_target();
            let resolved = match &target {
                RecipientTarget::AccountUser(uid) => {
                    if !active_member_ids.contains(uid) {
                        continue; // Fail-closed dangling member
                    }
                    let user_opt = users_map.get(uid);
                    let target_name = user_opt
                        .map(|u| u.name.clone())
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| "Member".to_owned());
                    let sg_opt = group
                        .user_subgroup_id(uid)
                        .and_then(|sid| active_subgroups.get(sid.as_str()).copied());
                    let avatar_url = user_opt
                        .map(|u| group.effective_member_avatar_url(u))
                        .unwrap_or_else(|| {
                            group.member_group_avatar_id(uid).map(AvatarId::public_url)
                        });
                    let avatar_source = user_opt
                        .map(|u| group.effective_member_avatar_source(u))
                        .unwrap_or_else(|| {
                            if group.has_member_group_avatar(uid) {
                                AvatarSource::Group
                            } else {
                                AvatarSource::None
                            }
                        });
                    (
                        "account_user".to_owned(),
                        uid.as_str().to_owned(),
                        target_name,
                        sg_opt.map(|s| s.id.as_str().to_owned()),
                        sg_opt.map(|s| s.name.clone()),
                        avatar_url,
                        Some(avatar_source),
                    )
                }
                RecipientTarget::ManagedPerson(mp_id) => {
                    let Some(mp) = active_managed.get(mp_id.as_str()).copied() else {
                        continue; // Fail-closed dangling managed person
                    };
                    let sg_opt = mp
                        .subgroup_id
                        .as_ref()
                        .and_then(|sid| active_subgroups.get(sid.as_str()).copied());
                    let avatar_url = mp.effective_avatar_url();
                    let avatar_source = if mp.has_custom_avatar() {
                        AvatarSource::Custom
                    } else {
                        AvatarSource::None
                    };
                    (
                        "managed_person".to_owned(),
                        mp.id.as_str().to_owned(),
                        mp.name.clone(),
                        sg_opt.map(|s| s.id.as_str().to_owned()),
                        sg_opt.map(|s| s.name.clone()),
                        avatar_url,
                        Some(avatar_source),
                    )
                }
                RecipientTarget::Subgroup(sg_id) => {
                    let Some(sg) = active_subgroups.get(sg_id.as_str()).copied() else {
                        continue; // Fail-closed dangling subgroup (checked BEFORE claim state!)
                    };
                    (
                        "subgroup".to_owned(),
                        sg.id.as_str().to_owned(),
                        sg.name.clone(),
                        Some(sg.id.as_str().to_owned()),
                        Some(sg.name.clone()),
                        sg.effective_avatar_url(),
                        Some(sg.avatar_source()),
                    )
                }
            };

            let (
                target_kind,
                target_id,
                target_name,
                subgroup_id,
                subgroup_name,
                avatar_url,
                avatar_source,
            ) = resolved;

            let url_opt = if present.url.trim().is_empty() {
                None
            } else {
                Some(present.url.clone())
            };
            let image_url_opt = present
                .image_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let norm_title = normalize_search_text(&present.name);
            let norm_description = normalize_search_text(&present.description);
            let norm_target_name = normalize_search_text(&target_name);
            let norm_subgroup_name = subgroup_name
                .as_deref()
                .map(normalize_search_text)
                .unwrap_or_default();
            let norm_url = normalize_search_text(strip_url_boilerplate(&present.url));

            // SURPRISE SHIELD GATE: check is_present_recipient FIRST before touching claim fields!
            if is_present_recipient(present, viewer, group) {
                // UNCONDITIONALLY BLIND — zero inspection of claimed_by / claimed_at / purchased
                // or group.admin_reveal_own_claims.
                candidates.push(SearchCandidate {
                    result_key: format!("present:{}", present.id),
                    entity_kind: SearchEntityKind::MyWish,
                    id: present.id.as_str().to_owned(),
                    group_id: group.id.clone(),
                    group_name: group.name.clone(),
                    currency: group.currency.clone(),
                    title: present.name.clone(),
                    subtitle: target_name.clone(),
                    description: present.description.clone(),
                    url: url_opt,
                    image_url: image_url_opt,
                    avatar_url,
                    avatar_source,
                    price_cents: present.price_cents,
                    target_kind: Some(target_kind.clone()),
                    target_id: Some(target_id.clone()),
                    target_name: Some(target_name),
                    subgroup_id,
                    subgroup_name,
                    is_minor: None,
                    is_admin: None,
                    is_pending: None,
                    claim_info: None,
                    updated_at: present.updated_at,
                    navigation: SearchNavigationView {
                        group_id: group.id.clone(),
                        tab: SearchNavigationTab::MyWishlist,
                        target_kind: Some(target_kind),
                        target_id: Some(target_id),
                        present_id: Some(present.id.as_str().to_owned()),
                    },
                    norm_title,
                    norm_description,
                    norm_target_name,
                    norm_subgroup_name,
                    norm_group_name: norm_group_name.clone(),
                    norm_url,
                    norm_claimed_by_name: String::new(),
                });
            } else {
                // Non-recipient wish: safe to project claim/purchase coordination state.
                // Never resolve display names for non-member/departed claimers.
                let claimed_by_me = present.is_buyer(viewer);
                let claimed_by_id = present.claimed_by.clone();
                let buyer_name = |id: &UserId| {
                    if !active_member_ids.contains(id) {
                        return "Member";
                    }
                    users_map
                        .get(id)
                        .map(|u| u.name.as_str())
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or("Member")
                };
                let claimed_by_name = claimed_by_id.as_ref().map(|id| buyer_name(id).to_owned());
                let claim_status = match &present.claimed_by {
                    None => SearchClaimStatus::Available,
                    Some(_) if present.purchased => SearchClaimStatus::Purchased,
                    Some(_) if claimed_by_me => SearchClaimStatus::ClaimedByMe,
                    Some(_) => SearchClaimStatus::ClaimedByOther,
                };
                let (entity_kind, nav_tab, updated_at) = if claimed_by_me {
                    (
                        SearchEntityKind::Buying,
                        SearchNavigationTab::MyBuying,
                        present.claimed_at.unwrap_or(present.updated_at),
                    )
                } else {
                    (
                        SearchEntityKind::OtherWish,
                        SearchNavigationTab::OthersWishlists,
                        present.updated_at,
                    )
                };
                // Keep the displayed claimer as the lead, but match all participating buyers.
                let mut norm_claimed_by_name = claimed_by_name
                    .as_deref()
                    .map(normalize_search_text)
                    .unwrap_or_default();
                for id in present.buyers().skip(1) {
                    norm_claimed_by_name.push(' ');
                    norm_claimed_by_name.push_str(&normalize_search_text(buyer_name(id)));
                }

                candidates.push(SearchCandidate {
                    result_key: format!("present:{}", present.id),
                    entity_kind,
                    id: present.id.as_str().to_owned(),
                    group_id: group.id.clone(),
                    group_name: group.name.clone(),
                    currency: group.currency.clone(),
                    title: present.name.clone(),
                    subtitle: target_name.clone(),
                    description: present.description.clone(),
                    url: url_opt,
                    image_url: image_url_opt,
                    avatar_url,
                    avatar_source,
                    price_cents: present.price_cents,
                    target_kind: Some(target_kind.clone()),
                    target_id: Some(target_id.clone()),
                    target_name: Some(target_name),
                    subgroup_id,
                    subgroup_name,
                    is_minor: None,
                    is_admin: None,
                    is_pending: None,
                    claim_info: Some(SearchClaimInfo {
                        status: claim_status,
                        claimed_by_id,
                        claimed_by_name,
                        claimed_by_me,
                        purchased: present.claimed_by.is_some() && present.purchased,
                    }),
                    updated_at,
                    navigation: SearchNavigationView {
                        group_id: group.id.clone(),
                        tab: nav_tab,
                        target_kind: Some(target_kind),
                        target_id: Some(target_id),
                        present_id: Some(present.id.as_str().to_owned()),
                    },
                    norm_title,
                    norm_description,
                    norm_target_name,
                    norm_subgroup_name,
                    norm_group_name: norm_group_name.clone(),
                    norm_url,
                    norm_claimed_by_name,
                });
            }
        }
    }

    authorized_groups_meta.sort_by(|a, b| {
        normalize_search_text(&a.1)
            .cmp(&normalize_search_text(&b.1))
            .then_with(|| a.0.as_str().cmp(b.0.as_str()))
    });

    (candidates, authorized_groups_meta)
}

fn score_field_for_token(field: &str, token: &str, exact_w: u32, prefix_w: u32, sub_w: u32) -> u32 {
    if field.is_empty() || token.is_empty() || !field.contains(token) {
        return 0;
    }
    let mut best = sub_w;
    for word in field.split_ascii_whitespace() {
        if word == token {
            return exact_w;
        }
        if word.starts_with(token) && prefix_w > best {
            best = prefix_w;
        }
    }
    best
}

fn match_and_score_candidate(
    c: &SearchCandidate,
    query: &SearchQuery,
) -> Option<(u32, Vec<SearchMatchedField>)> {
    if query.tokens.is_empty() {
        // Empty/whitespace query browses all authorized items; punctuation-only
        // non-empty queries (e.g., "!!!") return 0 matches instead of dumping everything.
        return if query.raw_query.is_empty() {
            Some((0, Vec::new()))
        } else {
            None
        };
    }

    let mut total_score: u32 = 0;
    let mut matched_set: BTreeSet<SearchMatchedField> = BTreeSet::new();

    // Full-query bonuses on title
    if !query.normalized_query.is_empty() {
        if c.norm_title == query.normalized_query {
            total_score = total_score.saturating_add(200);
            matched_set.insert(SearchMatchedField::Title);
        } else if c.norm_title.starts_with(&query.normalized_query) {
            total_score = total_score.saturating_add(120);
            matched_set.insert(SearchMatchedField::Title);
        } else if query.tokens.len() > 1 && c.norm_title.contains(&query.normalized_query) {
            total_score = total_score.saturating_add(40);
            matched_set.insert(SearchMatchedField::Title);
        }
    }

    // AND semantics: every token must match at least one allowed normalized field.
    for token in &query.tokens {
        let mut token_matched = false;

        let s_title = score_field_for_token(&c.norm_title, token, 60, 45, 30);
        if s_title > 0 {
            total_score = total_score.saturating_add(s_title);
            matched_set.insert(SearchMatchedField::Title);
            token_matched = true;
        }

        let s_target = score_field_for_token(&c.norm_target_name, token, 35, 25, 15);
        if s_target > 0 {
            total_score = total_score.saturating_add(s_target);
            matched_set.insert(SearchMatchedField::TargetName);
            token_matched = true;
        }

        let s_sg = score_field_for_token(&c.norm_subgroup_name, token, 35, 25, 15);
        if s_sg > 0 {
            total_score = total_score.saturating_add(s_sg);
            matched_set.insert(SearchMatchedField::SubgroupName);
            token_matched = true;
        }

        let s_desc = score_field_for_token(&c.norm_description, token, 20, 14, 8);
        if s_desc > 0 {
            total_score = total_score.saturating_add(s_desc);
            matched_set.insert(SearchMatchedField::Description);
            token_matched = true;
        }

        let s_grp = score_field_for_token(&c.norm_group_name, token, 20, 14, 8);
        if s_grp > 0 {
            total_score = total_score.saturating_add(s_grp);
            matched_set.insert(SearchMatchedField::GroupName);
            token_matched = true;
        }

        if !c.norm_url.is_empty() && c.norm_url.contains(token.as_str()) {
            total_score = total_score.saturating_add(6);
            matched_set.insert(SearchMatchedField::Url);
            token_matched = true;
        }

        // Only non-recipient wishes populate `norm_claimed_by_name` (`MyWish` is always empty).
        if !c.norm_claimed_by_name.is_empty() && c.norm_claimed_by_name.contains(token.as_str()) {
            total_score = total_score.saturating_add(6);
            matched_set.insert(SearchMatchedField::ClaimedByName);
            token_matched = true;
        }

        if !token_matched {
            return None;
        }
    }

    Some((total_score, matched_set.into_iter().collect()))
}

fn matches_entity_filter(c: &SearchCandidate, query: &SearchQuery) -> bool {
    query.entities.is_empty() || query.entities.contains(&c.entity_kind)
}

fn matches_group_filter(c: &SearchCandidate, query: &SearchQuery) -> bool {
    query
        .group_id
        .as_ref()
        .is_none_or(|gid| &c.group_id == gid)
}

fn matches_status_filter(c: &SearchCandidate, query: &SearchQuery) -> bool {
    match query.status {
        SearchStatusFilter::All => true,
        other => c.claim_info.as_ref().is_some_and(|ci| other.matches(ci.status)),
    }
}

fn matches_price_filter(c: &SearchCandidate, query: &SearchQuery) -> bool {
    if !query.has_price_filter() {
        return true;
    }
    if !c.entity_kind.is_wish() {
        return false;
    }
    match query.has_price {
        Some(false) => c.price_cents.is_none(),
        Some(true) => {
            let Some(price) = c.price_cents else {
                return false;
            };
            query.min_price_cents.is_none_or(|min_c| price >= min_c)
                && query.max_price_cents.is_none_or(|max_c| price <= max_c)
        }
        None => {
            let Some(price) = c.price_cents else {
                return false;
            };
            query.min_price_cents.is_none_or(|min_c| price >= min_c)
                && query.max_price_cents.is_none_or(|max_c| price <= max_c)
        }
    }
}

/// Stage 2: Pure deterministic global search, disjunctive facet computation, sorting,
/// truncation, and grouping over authorized snapshots.
pub fn execute_global_search(
    snapshots: &[SearchSnapshotGroup<'_>],
    viewer: &UserId,
    users_map: &HashMap<UserId, User>,
    query: &SearchQuery,
) -> GlobalSearchView {
    let (candidates, authorized_groups_meta) =
        project_search_candidates(snapshots, viewer, users_map);

    // Text-matched candidates form the universe for disjunctive facet aggregation and filtering.
    let text_matched: Vec<(&SearchCandidate, u32, Vec<SearchMatchedField>)> = candidates
        .iter()
        .filter_map(|c| {
            let (score, fields) = match_and_score_candidate(c, query)?;
            Some((c, score, fields))
        })
        .collect();

    // Disjunctive (exclude-self) facet counts:
    let mut entity_counts: BTreeMap<SearchEntityKind, usize> = BTreeMap::new();
    let mut group_counts: HashMap<&GroupId, usize> = HashMap::new();
    let mut status_counts: BTreeMap<SearchClaimStatus, usize> = BTreeMap::new();
    let mut price_counts: BTreeMap<SearchPriceBucket, usize> = BTreeMap::new();

    for (c, _, _) in &text_matched {
        let ok_entity = matches_entity_filter(c, query);
        let ok_group = matches_group_filter(c, query);
        let ok_status = matches_status_filter(c, query);
        let ok_price = matches_price_filter(c, query);

        if ok_group && ok_status && ok_price {
            *entity_counts.entry(c.entity_kind).or_insert(0) += 1;
        }
        if ok_entity && ok_status && ok_price {
            *group_counts.entry(&c.group_id).or_insert(0) += 1;
        }
        if ok_entity && ok_group && ok_price
            && let Some(ref ci) = c.claim_info
        {
            *status_counts.entry(ci.status).or_insert(0) += 1;
        }
        if ok_entity && ok_group && ok_status && c.entity_kind.is_wish() {
            let bucket = SearchPriceBucket::classify(c.price_cents);
            *price_counts.entry(bucket).or_insert(0) += 1;
        }
    }

    let facets = SearchFacetsView {
        by_entity: SearchEntityKind::ALL
            .iter()
            .map(|&entity_kind| SearchEntityFacetView {
                entity_kind,
                count: entity_counts.get(&entity_kind).copied().unwrap_or(0),
            })
            .collect(),
        by_group: authorized_groups_meta
            .iter()
            .map(|(group_id, group_name, currency)| SearchGroupFacetView {
                group_id: group_id.clone(),
                group_name: group_name.clone(),
                currency: currency.clone(),
                count: group_counts.get(group_id).copied().unwrap_or(0),
            })
            .collect(),
        by_status: SearchClaimStatus::ALL
            .iter()
            .map(|&status| SearchStatusFacetView {
                status,
                count: status_counts.get(&status).copied().unwrap_or(0),
            })
            .collect(),
        price_buckets: SearchPriceBucket::ALL
            .iter()
            .map(|&bucket| {
                let (min_cents, max_cents) = bucket.bounds();
                SearchPriceBucketFacetView {
                    bucket,
                    min_cents,
                    max_cents,
                    count: price_counts.get(&bucket).copied().unwrap_or(0),
                }
            })
            .collect(),
    };

    // Full filtered matches
    let mut filtered: Vec<(&SearchCandidate, u32, Vec<SearchMatchedField>)> = text_matched
        .into_iter()
        .filter(|(c, _, _)| {
            matches_entity_filter(c, query)
                && matches_group_filter(c, query)
                && matches_status_filter(c, query)
                && matches_price_filter(c, query)
        })
        .collect();

    // Deterministic total sort
    filtered.sort_by(|(a, sa, _), (b, sb, _)| {
        let tie_break = || {
            a.norm_title
                .cmp(&b.norm_title)
                .then_with(|| a.norm_group_name.cmp(&b.norm_group_name))
                .then_with(|| a.result_key.cmp(&b.result_key))
        };
        match query.sort {
            SearchSort::Relevance => sb
                .cmp(sa)
                .then_with(|| a.entity_kind.rank().cmp(&b.entity_kind.rank()))
                .then_with(tie_break),
            SearchSort::NameAsc => tie_break(),
            SearchSort::PriceAsc => price_sort_key(a, true)
                .cmp(&price_sort_key(b, true))
                .then_with(tie_break),
            SearchSort::PriceDesc => price_sort_key(a, false)
                .cmp(&price_sort_key(b, false))
                .then_with(tie_break),
            SearchSort::Recent => b.updated_at.cmp(&a.updated_at).then_with(tie_break),
        }
    });

    let total_matches = filtered.len();
    let truncated = total_matches > query.limit;

    // Pre-truncation group totals for accurate bucket headers
    let mut pre_trunc_entity_totals: BTreeMap<SearchEntityKind, usize> = BTreeMap::new();
    let mut pre_trunc_group_totals: HashMap<&GroupId, usize> = HashMap::new();
    for (c, _, _) in &filtered {
        *pre_trunc_entity_totals.entry(c.entity_kind).or_insert(0) += 1;
        *pre_trunc_group_totals.entry(&c.group_id).or_insert(0) += 1;
    }

    let mut results: Vec<SearchResultItemView> = filtered
        .into_iter()
        .take(query.limit)
        .map(|(c, score, matched_fields)| {
            let (claim_status, claimed_by_id, claimed_by_name, claimed_by_me, purchased) =
                match &c.claim_info {
                    Some(ci) => (
                        Some(ci.status),
                        ci.claimed_by_id.clone(),
                        ci.claimed_by_name.clone(),
                        Some(ci.claimed_by_me),
                        Some(ci.purchased),
                    ),
                    None => (None, None, None, None, None),
                };

            SearchResultItemView {
                family_avatars: Vec::new(),
                result_key: c.result_key.clone(),
                entity_kind: c.entity_kind,
                id: c.id.clone(),
                group_id: c.group_id.clone(),
                group_name: c.group_name.clone(),
                currency: c.currency.clone(),
                title: c.title.clone(),
                subtitle: c.subtitle.clone(),
                description: c.description.clone(),
                url: c.url.clone(),
                image_url: c.image_url.clone(),
                avatar_url: c.avatar_url.clone(),
                avatar_source: c.avatar_source,
                price_cents: c.price_cents,
                target_kind: c.target_kind.clone(),
                target_id: c.target_id.clone(),
                target_name: c.target_name.clone(),
                subgroup_id: c.subgroup_id.clone(),
                subgroup_name: c.subgroup_name.clone(),
                is_minor: c.is_minor,
                is_admin: c.is_admin,
                is_pending: c.is_pending,
                claim_status,
                claimed_by_id,
                claimed_by_name,
                claimed_by_me,
                purchased,
                score,
                matched_fields,
                updated_at: c.updated_at,
                navigation: c.navigation.clone(),
            }
        })
        .collect();

    // Build fallback stacks only for returned families, from authorized person projections.
    // Looking at the unfiltered candidates keeps the stack complete across facets and limits.
    let mut families: HashMap<_, _> = results
        .iter_mut()
        .filter(|item| item.entity_kind == SearchEntityKind::Subgroup)
        .map(|item| ((&item.group_id, item.id.as_str()), &mut item.family_avatars))
        .collect();
    if !families.is_empty() {
        for person in &candidates {
            if person.entity_kind == SearchEntityKind::Person
                && let Some(sg) = person.subgroup_id.as_deref()
                && let Some(stack) = families.get_mut(&(&person.group_id, sg))
                && let Some(kind) = &person.target_kind
            {
                stack.push(FamilyAvatarView {
                    name: person.title.clone(),
                    avatar_url: person.avatar_url.clone(),
                    kind: kind.clone(),
                });
            }
        }
        // Match People & Families order: accounts, managed people, then pending invitees.
        for stack in families.into_values() {
            stack.sort_by_cached_key(|person| (person.kind.clone(), person.name.to_lowercase()));
        }
    }

    let groups = build_result_groups(
        &results,
        query.group_by,
        &pre_trunc_entity_totals,
        &pre_trunc_group_totals,
        &authorized_groups_meta,
    );

    GlobalSearchView {
        query: query.raw_query.clone(),
        applied_filters: SearchAppliedFiltersView {
            entities: query.entities.iter().copied().collect(),
            group_id: query.group_id.clone(),
            status: query.status,
            has_price: query.has_price,
            min_price_cents: query.min_price_cents,
            max_price_cents: query.max_price_cents,
            group_by: query.group_by,
            sort: query.sort,
            limit: query.limit,
        },
        total_matches,
        truncated,
        results,
        groups,
        facets,
    }
}

fn price_sort_key(c: &SearchCandidate, ascending: bool) -> (u8, u64) {
    match (c.entity_kind.is_wish(), c.price_cents) {
        (true, Some(cents)) => {
            if ascending {
                (0, cents)
            } else {
                (0, u64::MAX - cents)
            }
        }
        (true, None) => (1, 0),
        (false, _) => (2, 0),
    }
}

fn build_result_groups(
    results: &[SearchResultItemView],
    group_by: SearchGroupBy,
    pre_trunc_entity_totals: &BTreeMap<SearchEntityKind, usize>,
    pre_trunc_group_totals: &HashMap<&GroupId, usize>,
    authorized_groups_meta: &[(GroupId, String, String)],
) -> Vec<SearchResultGroupView> {
    match group_by {
        SearchGroupBy::None => Vec::new(),
        SearchGroupBy::Entity => {
            const ORDER: [SearchEntityKind; 6] = [
                SearchEntityKind::OtherWish,
                SearchEntityKind::MyWish,
                SearchEntityKind::Buying,
                SearchEntityKind::Person,
                SearchEntityKind::Subgroup,
                SearchEntityKind::Group,
            ];
            let mut buckets = Vec::new();
            for kind in ORDER {
                let indices: Vec<usize> = results
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, item)| (item.entity_kind == kind).then_some(idx))
                    .collect();
                if !indices.is_empty() {
                    let returned_count = indices.len();
                    buckets.push(SearchResultGroupView {
                        key: kind.as_str().to_owned(),
                        label: kind.default_label().to_owned(),
                        group_id: None,
                        entity_kind: Some(kind),
                        total_matches: pre_trunc_entity_totals
                            .get(&kind)
                            .copied()
                            .unwrap_or(returned_count),
                        returned_count,
                        item_indices: indices,
                    });
                }
            }
            buckets
        }
        SearchGroupBy::Group => {
            let mut buckets = Vec::new();
            for (gid, gname, _) in authorized_groups_meta {
                let indices: Vec<usize> = results
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, item)| (&item.group_id == gid).then_some(idx))
                    .collect();
                if !indices.is_empty() {
                    let returned_count = indices.len();
                    buckets.push(SearchResultGroupView {
                        key: gid.as_str().to_owned(),
                        label: gname.clone(),
                        group_id: Some(gid.clone()),
                        entity_kind: None,
                        total_matches: pre_trunc_group_totals
                            .get(gid)
                            .copied()
                            .unwrap_or(returned_count),
                        returned_count,
                        item_indices: indices,
                    });
                }
            }
            buckets
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entities::{ManagedPerson, PendingMember, Subgroup};
    use crate::domain::ids::{
        InviteCode, ManagedPersonId, PendingMemberId, PresentId, SubgroupId,
    };

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_735_000_000 + secs, 0).expect("valid timestamp")
    }

    fn make_user(id: &str, name: &str, email: &str) -> User {
        User {
            id: UserId::new(id),
            google_sub: format!("sub-{id}"),
            email: email.to_owned(),
            name: name.to_owned(),
            avatar_url: None,
            custom_avatar_id: None,
            created_at: ts(1),
            updated_at: ts(1),
        }
    }

    fn make_fixture(
        personal_claim: (Option<UserId>, Option<DateTime<Utc>>, bool),
        subgroup_claim: (Option<UserId>, Option<DateTime<Utc>>, bool),
        dangling_claim: (Option<UserId>, Option<DateTime<Utc>>, bool),
    ) -> (UserId, Group, Vec<Present>, HashMap<UserId, User>) {
        let alice = make_user("u-alice", "Alice Rivera", "alice@example.com");
        let bob = make_user("u-bob", "Bob Chen", "bob@example.com");
        let carol = make_user("u-carol", "Carol Diaz", "carol@example.com");

        let sg_rivera = SubgroupId::new("sg-rivera");
        let sg_chen = SubgroupId::new("sg-chen");
        let sg_deleted = SubgroupId::new("sg-deleted");
        let mp_leo = ManagedPersonId::new("mp-leo");

        let mut admin_reveal = BTreeSet::new();
        admin_reveal.insert(alice.id.clone()); // Alice has admin reveal ON — search MUST stay blind!

        let mut member_subgroups = BTreeMap::new();
        member_subgroups.insert(alice.id.clone(), sg_rivera.clone());
        member_subgroups.insert(bob.id.clone(), sg_chen.clone());

        let group = Group {
            id: GroupId::new("grp-1"),
            name: "Holiday Circle".to_owned(),
            description: "Family winter exchange".to_owned(),
            currency: "EUR".to_owned(),
            invite_code: InviteCode::new("HOLIDAY1"),
            created_by: alice.id.clone(),
            member_ids: vec![alice.id.clone(), bob.id.clone(), carol.id.clone()],
            admin_ids: vec![alice.id.clone()],
            pending_members: vec![PendingMember {
                id: PendingMemberId::new("pm-1"),
                email: "dave@example.com".to_owned(),
                name: "Dave Pending".to_owned(),
                subgroup_id: Some(sg_chen.clone()),
                make_admin: false,
                avatar_id: None,
                added_by: alice.id.clone(),
                created_at: ts(5),
                last_invited_at: None,
                invite_sent_count: 0,
            }],
            admin_reveal_own_claims: admin_reveal,
            subgroups: vec![
                Subgroup {
                    id: sg_rivera.clone(),
                    avatar_id: None,
                    name: "Rivera Family".to_owned(),
                    description: "Alice household".to_owned(),
                    created_by: alice.id.clone(),
                    created_at: ts(2),
                },
                Subgroup {
                    id: sg_chen.clone(),
                    avatar_id: None,
                    name: "Chen Family".to_owned(),
                    description: "Bob household".to_owned(),
                    created_by: bob.id.clone(),
                    created_at: ts(3),
                },
            ],
            managed_persons: vec![ManagedPerson {
                id: mp_leo.clone(),
                name: "Leo Junior".to_owned(),
                email: Some("corrupted-minor-email@example.com".to_owned()),
                notes: "Loves trains".to_owned(),
                subgroup_id: Some(sg_chen.clone()),
                is_minor: true,
                parental_consent_attested: true,
                avatar_id: None,
                created_by: bob.id.clone(),
                created_at: ts(4),
            }],
            member_subgroups,
            member_contact_emails: BTreeMap::new(),
            member_avatars: BTreeMap::new(),
            created_at: ts(1),
        };

        let presents = vec![
            // Alice's own personal wish (SHIELDED)
            Present {
                id: PresentId::new("p-alice-1"),
                group_id: group.id.clone(),
                recipient_id: alice.id.clone(),
                recipient_target: Some(RecipientTarget::AccountUser(alice.id.clone())),
                created_by: Some(alice.id.clone()),
                name: "Ceramic Kettle".to_owned(),
                description: "Matte white pour-over".to_owned(),
                url: "https://shop.example/kettle".to_owned(),
                image_url: None,
                price_cents: Some(4500),
                claimed_by: personal_claim.0,
                co_buyers: None,
                claimed_at: personal_claim.1,
                purchased: personal_claim.2,
                created_at: ts(10),
                updated_at: ts(10),
            },
            // Alice's family shared wish (SHIELDED for Alice)
            Present {
                id: PresentId::new("p-rivera-1"),
                group_id: group.id.clone(),
                recipient_id: alice.id.clone(),
                recipient_target: Some(RecipientTarget::Subgroup(sg_rivera.clone())),
                created_by: Some(alice.id.clone()),
                name: "Family Board Game".to_owned(),
                description: "Cooperative evening game".to_owned(),
                url: String::new(),
                image_url: None,
                price_cents: Some(3200),
                claimed_by: subgroup_claim.0,
                co_buyers: None,
                claimed_at: subgroup_claim.1,
                purchased: subgroup_claim.2,
                created_at: ts(11),
                updated_at: ts(11),
            },
            // Dangling deleted-subgroup wish (FAIL-CLOSED skipped)
            Present {
                id: PresentId::new("p-dangling"),
                group_id: group.id.clone(),
                recipient_id: alice.id.clone(),
                recipient_target: Some(RecipientTarget::Subgroup(sg_deleted)),
                created_by: Some(alice.id.clone()),
                name: "Dangling Secret Wish".to_owned(),
                description: "Must never appear".to_owned(),
                url: String::new(),
                image_url: None,
                price_cents: Some(1500),
                claimed_by: dangling_claim.0,
                co_buyers: None,
                claimed_at: dangling_claim.1,
                purchased: dangling_claim.2,
                created_at: ts(12),
                updated_at: ts(12),
            },
            // Bob's wish — available
            Present {
                id: PresentId::new("p-bob-1"),
                group_id: group.id.clone(),
                recipient_id: bob.id.clone(),
                recipient_target: Some(RecipientTarget::AccountUser(bob.id.clone())),
                created_by: Some(bob.id.clone()),
                name: "LEGO Technic Crane".to_owned(),
                description: "Large crane kit".to_owned(),
                url: String::new(),
                image_url: None,
                price_cents: Some(8900),
                claimed_by: None,
                co_buyers: None,
                claimed_at: None,
                purchased: false,
                created_at: ts(13),
                updated_at: ts(13),
            },
            // Leo (managed minor) wish — claimed by Alice (Buying)
            Present {
                id: PresentId::new("p-leo-1"),
                group_id: group.id.clone(),
                recipient_id: bob.id.clone(),
                recipient_target: Some(RecipientTarget::ManagedPerson(mp_leo)),
                created_by: Some(bob.id.clone()),
                name: "Wooden Train Set".to_owned(),
                description: "Café express edition".to_owned(),
                url: String::new(),
                image_url: None,
                price_cents: Some(2400),
                claimed_by: Some(alice.id.clone()),
                co_buyers: None,
                claimed_at: Some(ts(20)),
                purchased: false,
                created_at: ts(14),
                updated_at: ts(14),
            },
            // Carol's wish — claimed & purchased by Bob
            Present {
                id: PresentId::new("p-carol-1"),
                group_id: group.id.clone(),
                recipient_id: carol.id.clone(),
                recipient_target: Some(RecipientTarget::AccountUser(carol.id.clone())),
                created_by: Some(carol.id.clone()),
                name: "Pel·lícula Clàssica Box".to_owned(),
                description: "Collector DVD".to_owned(),
                url: String::new(),
                image_url: None,
                price_cents: None,
                claimed_by: Some(bob.id.clone()),
                co_buyers: None,
                claimed_at: Some(ts(21)),
                purchased: true,
                created_at: ts(15),
                updated_at: ts(15),
            },
        ];

        let mut users = HashMap::new();
        let alice_id = alice.id.clone();
        users.insert(alice.id.clone(), alice);
        users.insert(bob.id.clone(), bob);
        users.insert(carol.id.clone(), carol);

        (alice_id, group, presents, users)
    }

    #[test]
    fn family_search_keeps_the_complete_stack_scoped_to_the_result_circle() {
        let empty = (None, None, false);
        let (viewer, mut group, _, users) = make_fixture(empty.clone(), empty.clone(), empty);
        let bob = UserId::new("u-bob");
        let photo = AvatarId::new("avt_0123456789abcdef0123456789abcdef");
        group.member_avatars.insert(bob.clone(), photo.clone());

        // Reuse subgroup IDs in another circle, with a different avatar and roster.
        let mut other = group.clone();
        other.id = GroupId::new("grp-2");
        other.name = "Winter Circle".to_owned();
        other.member_avatars.remove(&bob);
        other.pending_members.clear();
        let mut hidden = group.clone();
        hidden.id = GroupId::new("grp-3");
        hidden.member_ids.retain(|id| id != &viewer);
        let snapshots = [&group, &other, &hidden].map(|group| SearchSnapshotGroup {
            group,
            presents: &[],
        });
        let query = parse_search_query(RawSearchQuery {
            q: Some("Chen".to_owned()),
            entity: Some("subgroup".to_owned()),
            limit: Some("1".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let result = execute_global_search(&snapshots, &viewer, &users, &query);
        assert_eq!(result.total_matches, 2);
        assert_eq!(result.results.len(), 1);
        let family = &result.results[0];
        assert_eq!(family.group_id, group.id);
        let stack = &family.family_avatars;
        assert_eq!(stack.len(), 3);
        assert_eq!(stack[0].avatar_url, Some(photo.public_url()));
        assert_eq!(stack[1].name, "Leo Junior");
        assert_eq!(stack[2].name, "Dave Pending");
    }

    #[test]
    fn shared_purchase_is_searchable_by_co_buyer_but_blind_to_recipient() {
        let empty = (None, None, false);
        let bob = UserId::new("u-bob");
        let carol = UserId::new("u-carol");
        let (alice, group, mut presents, users) =
            make_fixture((Some(bob.clone()), Some(ts(100)), false), empty.clone(), empty);
        let search = |viewer: &UserId, presents: &[Present], status: &str| {
            let query = parse_search_query(RawSearchQuery {
                q: Some("kettle diaz".to_owned()),
                status: Some(status.to_owned()),
                ..Default::default()
            })
            .unwrap();
            let snapshot = [SearchSnapshotGroup {
                group: &group,
                presents,
            }];
            execute_global_search(&snapshot, viewer, &users, &query)
        };
        let blind = search(&alice, &presents, "all");
        assert_eq!(blind.total_matches, 0);
        presents[0].co_buyers = Some(vec![carol.clone()]);
        assert_eq!(search(&alice, &presents, "all"), blind);
        let buying = search(&carol, &presents, "claimed_by_me");
        assert_eq!(buying.total_matches, 1);
        assert_eq!(buying.results[0].entity_kind, SearchEntityKind::Buying);
        assert_eq!(buying.results[0].navigation.tab, SearchNavigationTab::MyBuying);
        assert_eq!(buying.results[0].claimed_by_id, Some(bob));
        assert_eq!(buying.results[0].claimed_by_me, Some(true));
        assert_eq!(search(&carol, &presents, "claimed_by_other").total_matches, 0);

        presents[0].purchased = true;
        assert_eq!(search(&alice, &presents, "all"), blind);
        assert_eq!(search(&carol, &presents, "purchased").total_matches, 1);
    }

    #[test]
    fn differential_surprise_shield_non_interference_across_full_query_grid() {
        let bob_id = UserId::new("u-bob");
        let (alice_id, g_a, p_a, u_a) = make_fixture((None, None, false), (None, None, false), (None, None, false));
        let (_, g_b, p_b, u_b) = make_fixture(
            (Some(bob_id.clone()), Some(ts(100)), false),
            (Some(bob_id.clone()), Some(ts(101)), false),
            (Some(bob_id.clone()), Some(ts(102)), false),
        );
        let (_, g_c, p_c, u_c) = make_fixture(
            (Some(bob_id.clone()), Some(ts(100)), true),
            (Some(bob_id.clone()), Some(ts(101)), true),
            (Some(bob_id), Some(ts(102)), true),
        );

        let snap_a = [SearchSnapshotGroup { group: &g_a, presents: &p_a }];
        let snap_b = [SearchSnapshotGroup { group: &g_b, presents: &p_b }];
        let snap_c = [SearchSnapshotGroup { group: &g_c, presents: &p_c }];

        for q in ["", "kettle", "bob", "family", "game", "dangling"] {
            for entity in ["all", "my_wish", "other_wish", "buying", "person", "subgroup", "group", "my_wish,other_wish"] {
                for status in ["all", "available", "claimed_by_me", "claimed_by_other", "purchased"] {
                    for has_price in [None, Some("true"), Some("false")] {
                        for sort in ["relevance", "name_asc", "price_asc", "price_desc", "recent"] {
                            for group_by in ["none", "entity", "group"] {
                                let query = parse_search_query(RawSearchQuery {
                                    q: Some(q.to_owned()),
                                    entity: Some(entity.to_owned()),
                                    group_id: None,
                                    status: Some(status.to_owned()),
                                    has_price: has_price.map(str::to_owned),
                                    min_price_cents: None,
                                    max_price_cents: None,
                                    group_by: Some(group_by.to_owned()),
                                    sort: Some(sort.to_owned()),
                                    limit: None,
                                })
                                .expect("valid query");

                                let res_a = execute_global_search(&snap_a, &alice_id, &u_a, &query);
                                let res_b = execute_global_search(&snap_b, &alice_id, &u_b, &query);
                                let res_c = execute_global_search(&snap_c, &alice_id, &u_c, &query);

                                assert_eq!(
                                    res_a, res_b,
                                    "Surprise Shield leaked claim state for q={q} entity={entity} status={status} sort={sort} group_by={group_by}"
                                );
                                assert_eq!(
                                    res_a, res_c,
                                    "Surprise Shield leaked purchase state for q={q} entity={entity} status={status} sort={sort} group_by={group_by}"
                                );

                                for item in &res_a.results {
                                    assert_ne!(item.id, "p-dangling", "dangling wish must be skipped fail-closed");
                                    if item.entity_kind == SearchEntityKind::MyWish {
                                        assert!(item.claim_status.is_none());
                                        assert!(item.claimed_by_id.is_none());
                                        assert!(item.claimed_by_name.is_none());
                                        assert!(item.claimed_by_me.is_none());
                                        assert!(item.purchased.is_none());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn facet_conservation_and_grouping_partition_are_exact() {
        let (alice_id, g, p, u) = make_fixture((None, None, false), (None, None, false), (None, None, false));
        let snap = [SearchSnapshotGroup { group: &g, presents: &p }];

        for group_by in ["none", "entity", "group"] {
            let query = parse_search_query(RawSearchQuery {
                group_by: Some(group_by.to_owned()),
                ..Default::default()
            })
            .unwrap();
            let res = execute_global_search(&snap, &alice_id, &u, &query);

            let entity_sum: usize = res.facets.by_entity.iter().map(|f| f.count).sum();
            let group_sum: usize = res.facets.by_group.iter().map(|f| f.count).sum();
            let status_sum: usize = res.facets.by_status.iter().map(|f| f.count).sum();
            let non_recipient_wishes: usize = res
                .facets
                .by_entity
                .iter()
                .filter(|f| matches!(f.entity_kind, SearchEntityKind::OtherWish | SearchEntityKind::Buying))
                .map(|f| f.count)
                .sum();

            assert_eq!(entity_sum, res.total_matches);
            assert_eq!(group_sum, res.total_matches);
            assert_eq!(status_sum, non_recipient_wishes);

            if group_by != "none" {
                let mut seen = BTreeSet::new();
                for bucket in &res.groups {
                    assert!(!bucket.item_indices.is_empty());
                    assert_eq!(bucket.returned_count, bucket.item_indices.len());
                    for &idx in &bucket.item_indices {
                        assert!(idx < res.results.len());
                        assert!(seen.insert(idx), "duplicate index across groups");
                    }
                }
                assert_eq!(seen.len(), res.results.len(), "grouping dropped items");
            }
        }
    }

    #[test]
    fn diacritic_catalan_german_arabic_normalization_and_coppa_minor_isolation() {
        assert_eq!(normalize_search_text("Café Pel·lícula Straße"), "cafe pellicula strasse");
        assert_eq!(normalize_search_text("أحمد المدينة"), "احمد المدينه");

        let (alice_id, g, p, u) = make_fixture((None, None, false), (None, None, false), (None, None, false));
        let snap = [SearchSnapshotGroup { group: &g, presents: &p }];

        let q_cat = parse_search_query(RawSearchQuery {
            q: Some("pellicula".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let r_cat = execute_global_search(&snap, &alice_id, &u, &q_cat);
        assert!(r_cat.results.iter().any(|r| r.id == "p-carol-1"));

        let q_cafe = parse_search_query(RawSearchQuery {
            q: Some("cafe".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let r_cafe = execute_global_search(&snap, &alice_id, &u, &q_cafe);
        assert!(r_cafe.results.iter().any(|r| r.id == "p-leo-1"));

        // COPPA minor corrupted email must NEVER be searchable
        let q_minor_email = parse_search_query(RawSearchQuery {
            q: Some("corrupted-minor-email".to_owned()),
            ..Default::default()
        })
        .unwrap();
        let r_minor = execute_global_search(&snap, &alice_id, &u, &q_minor_email);
        assert!(r_minor.results.is_empty());
    }

    #[test]
    fn query_validation_enforces_all_bounds() {
        assert!(parse_search_query(RawSearchQuery {
            q: Some("a".repeat(SEARCH_MAX_QUERY_LEN)),
            ..Default::default()
        })
        .is_ok());
        assert!(parse_search_query(RawSearchQuery {
            q: Some("a".repeat(SEARCH_MAX_QUERY_LEN + 1)),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            q: Some("t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11".to_owned()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            limit: Some("0".to_owned()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            limit: Some((SEARCH_MAX_LIMIT + 1).to_string()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            min_price_cents: Some("5000".to_owned()),
            max_price_cents: Some("1000".to_owned()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            has_price: Some("false".to_owned()),
            min_price_cents: Some("100".to_owned()),
            ..Default::default()
        })
        .is_err());
        assert!(parse_search_query(RawSearchQuery {
            entity: Some("bogus".to_owned()),
            ..Default::default()
        })
        .is_err());
    }
}
