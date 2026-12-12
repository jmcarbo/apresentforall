//! Dated, public store listings for when no live product page is available.
//! No request, cache of users' wishes or fuzzy product matching is involved.
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use chrono::{Datelike, NaiveDate};
use serde::Deserialize;
use url::Url;

use super::catalog_policy::{matches_listing, price_is_recent};
use super::links::is_tracking_pair;
use super::ssrf::validate_url_precheck;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::{MAX_PRICE_CENTS, validate_currency, validate_present_input};

const MAX_BYTES: u64 = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listing {
    url: String,
    alias: Option<String>,
    checked_on: NaiveDate,
    name: String,
    description: String,
    image_url: String,
    offer: Option<Offer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    price_cents: u64,
    currency: String,
}

#[derive(Default)]
pub(super) struct Catalog(Vec<Listing>);

/// The live HTTP request retains its entire query. Ignore only recognized
/// tracking pairs for this comparison, preserving SKU, fragment, order,
/// duplicate keys and encoding without a form decode/re-encode round trip.
fn listing_key(url: &Url) -> String {
    let Some(query) = url.query() else {
        return url.to_string();
    };
    let selectors: Vec<_> = query.split('&').filter(|s| !is_tracking_pair(s)).collect();
    let mut key = url.clone();
    key.set_query(
        (!selectors.is_empty())
            .then(|| selectors.join("&"))
            .as_deref(),
    );
    key.into()
}

fn public_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    validate_url_precheck(&url, false, false).ok()?;
    (url.scheme() == "https" && url.port().is_none() && url.as_str() == raw).then_some(url)
}

impl Listing {
    fn metadata(&self, today: NaiveDate) -> Option<ExtractedPresentMetadata> {
        let product = public_url(&self.url)?;
        public_url(&self.image_url)?;
        let photo = super::images::resolve(&self.image_url, &product)?;
        if let Some(raw) = &self.alias {
            let alias = public_url(raw)?;
            if alias.origin() != product.origin()
                || alias.query() != product.query()
                || alias.fragment() != product.fragment()
            {
                return None;
            }
        }
        let offer = self.offer.as_ref().filter(|offer| {
            price_is_recent(today.num_days_from_ce(), self.checked_on.num_days_from_ce())
                && (1..=MAX_PRICE_CENTS).contains(&offer.price_cents)
                && validate_currency(Some(&offer.currency)).as_ref().ok() == Some(&offer.currency)
        });
        let gift = validate_present_input(
            &self.name,
            &self.description,
            &self.url,
            Some(&photo),
            offer.map(|offer| offer.price_cents),
        )
        .ok()?;
        Some(ExtractedPresentMetadata {
            link_only: false,
            catalog_date: Some(self.checked_on),
            url: gift.url,
            site_name: Some(product.host_str()?.trim_start_matches("www.").to_owned()),
            name: Some(gift.name),
            description: Some(gift.description),
            image_url: gift.image_url,
            price_cents: gift.price_cents,
            currency: offer.map(|offer| offer.currency.clone()),
        })
    }
}

impl Catalog {
    /// Deployment data is optional. A missing, oversized or malformed file
    /// leaves live scraping and ordinary link drafts available.
    pub(super) fn load(path: &Path) -> Self {
        match File::open(path).and_then(Self::read) {
            Ok(catalog) => catalog,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(_) => {
                tracing::warn!("public product catalog unavailable or invalid");
                Self::default()
            }
        }
    }

    fn read(source: impl Read) -> io::Result<Self> {
        let mut bytes = Vec::new();
        source.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(io::Error::other)
    }

    /// Reject ambiguous matches, even when one entry matches via an alias.
    pub(super) fn lookup(&self, url: &Url, today: NaiveDate) -> Option<ExtractedPresentMetadata> {
        let key = listing_key(url);
        let mut matches = self
            .0
            .iter()
            .filter(|entry| matches_listing(&key, &entry.url, entry.alias.as_deref()));
        let entry = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        entry.metadata(today)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Days;
    use serde_json::json;

    fn bundled() -> Catalog {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("static/product-catalog.json");
        let catalog = Catalog::load(&path);
        assert!(!catalog.0.is_empty());
        catalog
    }

    fn sample() -> serde_json::Value {
        json!({
            "url": "https://shop.example/goods/123?variant=r%2B1",
            "alias": "https://shop.example/m/goods/123?variant=r%2B1",
            "checked_on": "2026-03-03",
            "name": "Red mug",
            "description": "300 ml",
            "image_url": "https://images.example/mug.jpg?w=800&crop=center",
            "offer": {"price_cents": 1899, "currency": "EUR"}
        })
    }

    #[test]
    fn shipped_listings_resolve_uniquely_and_preserve_the_verified_photo_after_price_expiry() {
        let catalog = bundled();
        for row in &catalog.0 {
            for raw in [Some(&row.url), row.alias.as_ref()].into_iter().flatten() {
                let url = Url::parse(raw).unwrap();
                assert_eq!(listing_key(&url), *raw);
                let current = catalog.lookup(&url, row.checked_on).unwrap();
                assert_eq!(current.url, row.url);
                assert_eq!(current.catalog_date, Some(row.checked_on));
                assert!(!current.link_only);
                assert_eq!(current.image_url.as_deref(), Some(row.image_url.as_str()));
                assert_eq!(
                    current.price_cents,
                    row.offer.as_ref().map(|o| o.price_cents)
                );
                assert_eq!(
                    current.currency.as_ref(),
                    row.offer.as_ref().map(|o| &o.currency)
                );
                assert_eq!(
                    catalog.lookup(&url, row.checked_on + Days::new(6)).unwrap(),
                    current
                );
                let expired = catalog.lookup(&url, row.checked_on + Days::new(7)).unwrap();
                assert_eq!(expired.image_url, current.image_url);
                assert_eq!((expired.price_cents, expired.currency), (None, None));
            }
        }
    }

    #[test]
    fn only_tracking_may_vary_even_for_an_explicit_alias() {
        let row: Listing = serde_json::from_value(sample()).unwrap();
        let today = row.checked_on;
        let catalog = Catalog(vec![row]);
        let key = "https://shop.example/m/goods/123?utm_source=app&variant=r%2B1&utm_medium=share";
        let lookup = |s: &str| catalog.lookup(&Url::parse(s).unwrap(), today);
        let hit = lookup(key).unwrap();
        assert_eq!(hit.url, "https://shop.example/goods/123?variant=r%2B1");
        assert_eq!(hit.price_cents, Some(1899));
        for other in [
            key.replace("shop.example", "shop.example.invalid"),
            key.replace("shop.example", "user@shop.example"),
            key.replace("https:", "http:"),
            key.replace("123", "124"),
            key.replace("r%2B1", "r+1"),
            key.replace("r%2B1", "blue"),
            key.replace("variant=r%2B1&", ""),
            format!("{key}&variant=r%2B1"),
            format!("{key}&size=L"),
            format!("{key}&utm_color=blue"),
            format!("{key}#/sku/188"),
        ] {
            assert!(lookup(&other).is_none(), "{other}");
        }
    }

    #[test]
    fn rejects_bad_files_ambiguous_products_and_unusable_photos() {
        assert!(Catalog::read(b"[{{".as_slice()).is_err());
        assert!(Catalog::read(io::repeat(b' ')).is_err());
        let today = NaiveDate::from_ymd_opt(2026, 3, 3).unwrap();
        let product = Url::parse(sample()["url"].as_str().unwrap()).unwrap();
        let duplicate = serde_json::to_vec(&[sample(), sample()]).unwrap();
        let catalog = Catalog::read(duplicate.as_slice()).unwrap();
        assert!(catalog.lookup(&product, today).is_none());
        for (field, value) in [
            ("image_url", "http://images.example/mug.jpg"),
            ("image_url", "https://user:pass@images.example/mug.jpg"),
            ("image_url", "https://127.0.0.1/mug.jpg"),
            ("image_url", "https://images.example/placeholder.jpg"),
            ("alias", "https://other.example/m/goods/123?variant=r%2B1"),
            ("alias", "https://shop.example/m/goods/123?variant=blue"),
        ] {
            let mut raw = sample();
            raw[field] = json!(value);
            let listing: Listing = serde_json::from_value(raw).unwrap();
            assert!(listing.metadata(today).is_none(), "{field} {value}");
        }
    }

    #[test]
    fn unusable_offers_do_not_hide_the_product() {
        let mut row: Listing = serde_json::from_value(sample()).unwrap();
        let today = row.checked_on;
        for (price, currency) in [(0, "EUR"), (MAX_PRICE_CENTS + 1, "EUR"), (99, "")] {
            row.offer = Some(Offer {
                price_cents: price,
                currency: currency.to_owned(),
            });
            let current = row.metadata(today).unwrap();
            assert!(current.image_url.is_some());
            assert_eq!((current.price_cents, current.currency), (None, None));
        }
    }
}
