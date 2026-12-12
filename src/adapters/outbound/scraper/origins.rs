use url::Url;

use super::generic::{MAX_EXTRACTED_NAME_LEN, humanize_url_slug};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_URL_LEN;

pub(super) fn is_store(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && matches!(
            url.host_str(),
            Some("origins.eu" | "www.origins.eu" | "m.origins.eu")
        )
}

fn numeric_id(value: &str) -> bool {
    (1..=20).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// Parse the client-side variant selector independently of store recognition.
pub(super) fn sku(url: &Url) -> Option<&str> {
    let id = url.fragment()?.strip_prefix("/sku/")?;
    numeric_id(id).then_some(id)
}

fn valid_slug(slug: &str) -> bool {
    slug.bytes().any(|b| b.is_ascii_alphabetic())
        && slug
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Derive an editable draft from a recognizable product link when no page data
/// is available. The link alone says nothing about price, currency or images.
pub(super) fn product_from_link(url: &Url) -> Option<ExtractedPresentMetadata> {
    if !is_store(url) || url.as_str().len() > MAX_URL_LEN {
        return None;
    }
    let variant = sku(url)?;
    let path: Vec<_> = url.path_segments()?.collect();
    let [
        country,
        language,
        "product",
        category_id,
        product_id,
        category,
        section,
        line,
        item,
    ] = path.as_slice()
    else {
        return None;
    };
    let locale = |code: &str| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic());
    if !locale(country)
        || !locale(language)
        || !numeric_id(category_id)
        || !numeric_id(product_id)
        || !valid_slug(category)
        || !valid_slug(section)
        || !valid_slug(line)
        || !valid_slug(item)
        || line.len() + 1 + item.len() > MAX_EXTRACTED_NAME_LEN
    {
        return None;
    }

    Some(ExtractedPresentMetadata {
        url: url.to_string(),
        name: Some(humanize_url_slug(&format!("{line}-{item}"))?),
        description: Some(format!("Origins · SKU {variant}")),
        site_name: Some("Origins".to_owned()),
        image_url: None,
        price_cents: None,
        currency: None,
        link_only: true,
        catalog_date: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "https://m.origins.eu/es/en/product/15360/10484/bath-body/sensory/ginger-essence/sensuous-skin-scent#/sku/22426";

    #[test]
    fn derives_only_fields_available_from_the_product_link() {
        let draft = product_from_link(&Url::parse(LINK).unwrap()).unwrap();
        assert_eq!(draft.url, LINK);
        assert!(draft.link_only);
        assert_eq!(
            draft.name.as_deref(),
            Some("Ginger Essence Sensuous Skin Scent")
        );
        assert_eq!(draft.description.as_deref(), Some("Origins · SKU 22426"));
        assert_eq!(draft.site_name.as_deref(), Some("Origins"));
        assert_eq!(draft.image_url, None);
        assert_eq!(draft.price_cents, None);
        assert_eq!(draft.currency, None);

        for host in ["www.origins.eu", "origins.eu"] {
            let url = Url::parse(&format!(
                "https://{host}/de/de/product/7/123/skin-care/face/green-tea/day-cream?ref=share#/sku/987"
            )).unwrap();
            let draft = product_from_link(&url).unwrap();
            assert_eq!(draft.name.as_deref(), Some("Green Tea Day Cream"));
            assert_eq!(draft.description.as_deref(), Some("Origins · SKU 987"));
            assert_eq!(draft.url, url.as_str());
        }
    }

    #[test]
    fn rejects_untrusted_hosts_and_ambiguous_or_malformed_links() {
        for (from, to) in [
            ("https:", "http:"),
            ("m.origins.eu", "m.origins.eu.example.com"),
            ("m.origins.eu", "other.origins.eu"),
            ("m.origins.eu", "m.origins.eu:8443"),
            ("m.origins.eu", "user:password@m.origins.eu"),
            ("es/en", "es/123"),
            ("/product/", "/search/"),
            ("15360", "abc"),
            ("10484", ""),
            ("sensory/", ""),
            ("ginger-essence", "ginger%2Fessence"),
            ("sensuous-skin-scent", "---"),
            ("#/sku/22426", ""),
            ("22426", ""),
            ("22426", "22426/x"),
            ("22426", "22426abc"),
            ("22426", "123456789012345678901"),
        ] {
            let url = Url::parse(&LINK.replace(from, to)).unwrap();
            assert!(product_from_link(&url).is_none(), "{url}");
        }
        let long = LINK.replace("ginger-essence", &"a".repeat(MAX_EXTRACTED_NAME_LEN));
        assert!(product_from_link(&Url::parse(&long).unwrap()).is_none());

        let local = Url::parse("http://127.0.0.1:3000/#/sku/22426").unwrap();
        assert_eq!(sku(&local), Some("22426"));
        assert!(product_from_link(&local).is_none());
    }
}
