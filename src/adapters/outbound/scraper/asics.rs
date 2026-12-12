use serde_json::Value;
use url::Url;

use super::generic::{MAX_EXTRACTED_NAME_LEN, humanize_url_slug};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_URL_LEN;

pub(super) struct ProductLink<'a> {
    url: &'a Url,
    slug: &'a str,
    style: &'a str,
    size: String,
}

impl<'a> ProductLink<'a> {
    pub(super) fn parse(url: &'a Url) -> Option<Self> {
        if url.scheme() != "https"
            || !matches!(url.host_str(), Some("www.asics.com" | "asics.com"))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.as_str().len() > MAX_URL_LEN
        {
            return None;
        }
        let path: Vec<_> = url.path_segments()?.collect();
        let [country, locale, slug, "p", file] = path.as_slice() else {
            return None;
        };
        let (language, region) = locale.split_once('-')?;
        let style = file.strip_suffix(".html")?;
        let (model, color) = style.split_once('-')?;
        let code = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic());
        if !code(country)
            || !code(language)
            || region != *country
            || slug.len() > MAX_EXTRACTED_NAME_LEN
            || !slug.bytes().any(|b| b.is_ascii_alphabetic())
            || !slug
                .split('-')
                .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric()))
            || model.len() != 8
            || !model.bytes().all(|b| b.is_ascii_alphanumeric())
            || !model.bytes().any(|b| b.is_ascii_digit())
            || color.len() != 3
            || !color.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }

        let mut sizes = url.query_pairs().filter(|(key, _)| key == "size");
        let size = sizes.next()?.1;
        if sizes.next().is_some()
            || !matches!(
                size.as_ref(),
                "XXS" | "XS" | "S" | "M" | "L" | "XL" | "XXL" | "2XL" | "3XL" | "4XL"
            )
        {
            return None;
        }
        Some(Self {
            url,
            slug,
            style,
            size: size.into_owned(),
        })
    }

    pub(super) fn draft(&self) -> ExtractedPresentMetadata {
        ExtractedPresentMetadata {
            link_only: true,
            catalog_date: None,
            url: self.url.to_string(),
            name: humanize_url_slug(self.slug).map(|name| name.replacen("Asics ", "ASICS ", 1)),
            description: Some(format!("Size {} · ASICS {}", self.size, self.style)),
            site_name: Some("ASICS".to_owned()),
            price_cents: None,
            currency: None,
            image_url: None,
        }
    }

    /// Keep a size dropped by a canonical redirect on the saved link only.
    /// Never restore tracking parameters or override an explicit size.
    pub(super) fn restore_size(&self, destination: &mut Url) {
        if destination.origin() == self.url.origin()
            && destination.path() == self.url.path()
            && !destination.query_pairs().any(|(key, _)| key == "size")
        {
            destination
                .query_pairs_mut()
                .append_pair("size", &self.size);
        }
    }

    /// Remove swatches and other sizes before the generic parser can use
    /// the first variant. Keep the page-level offer if the size is ambiguous.
    pub(super) fn take_variant(&self, group: &mut Value) -> Option<Value> {
        if group.get("@type")? != "ProductGroup" {
            return None;
        }
        let Value::Array(variants) = group.as_object_mut()?.remove("hasVariant")? else {
            return None;
        };
        if variants.len() > 32 {
            return None;
        }
        let mut matches = variants.into_iter().filter(|v| {
            v.get("size").and_then(Value::as_str) == Some(&self.size)
                && v.pointer("/isVariantOf/@id")
                    .and_then(Value::as_str)
                    .and_then(|id| Url::parse(id).ok())
                    .is_some_and(|id| {
                        id.origin() == self.url.origin() && id.path() == self.url.path()
                    })
        });
        let selected = matches.next()?;
        matches.next().is_none().then_some(selected)
    }

    pub(super) fn description(&self, color: Option<&str>, text: Option<&str>) -> String {
        let mut result = format!("Size {}", self.size);
        if let Some(color) = color {
            result.push_str(" · ");
            result.push_str(color);
        }
        if let Some(text) = text {
            result.push_str(" — ");
            result.push_str(text);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::outbound::scraper::http_scraper::extract_metadata_from_html;

    const LINK: &str =
        "https://www.asics.com/es/en-es/asics-core-jacket/p/2012D180-001.html?size=M";
    const PAGE: &str = include_str!("../../../../tests/fixtures/asics_core_jacket.html");

    #[test]
    fn fills_the_jacket_wish_and_keeps_the_selected_size() {
        let url = Url::parse(LINK).unwrap();
        let meta = extract_metadata_from_html(PAGE, &url);
        assert!(!meta.link_only);
        assert_eq!(meta.url, LINK);
        assert_eq!(meta.name.as_deref(), Some("ASICS CORE JACKET"));
        assert_eq!(meta.site_name.as_deref(), Some("ASICS"));
        assert_eq!(
            meta.description.as_deref(),
            Some(
                "Size M · Performance Black — This is our preferred jacket for everyday running. Main fabric: 100% Polyester"
            )
        );
        assert_eq!(meta.price_cents, Some(7000));
        assert_eq!(meta.currency.as_deref(), Some("EUR"));
        assert_eq!(
            meta.image_url.as_deref(),
            Some("https://images.asics.com/is/image/asics/2012D180_001_GF_FT_GLB?$sfcc-product$")
        );
    }

    #[test]
    fn only_a_unique_matching_size_can_override_the_product_offer() {
        let url = Url::parse(LINK).unwrap();
        let sale = PAGE.replace("\"price\": 70}", "\"price\": 55}");
        assert_eq!(
            extract_metadata_from_html(&sale, &url).price_cents,
            Some(5500)
        );
        let ambiguous = sale.replace("N/A", "M");
        assert_eq!(
            extract_metadata_from_html(&ambiguous, &url).price_cents,
            Some(7000)
        );

        let group_only = &sale[sale.find("</script>").unwrap()..];
        let other_size = Url::parse(&LINK.replace("size=M", "size=L")).unwrap();
        let meta = extract_metadata_from_html(group_only, &other_size);
        assert_eq!(meta.description.as_deref(), Some("Size L"));
        assert!(meta.image_url.is_none() && meta.price_cents.is_none());
    }

    #[test]
    fn unavailable_store_suggests_only_details_from_a_recognized_link() {
        let url = Url::parse(LINK).unwrap();
        let meta =
            extract_metadata_from_html("<title>Access Denied</title><p>Please wait</p>", &url);
        assert_eq!(meta, super::super::product_from_link(&url).unwrap());
        assert!(meta.link_only);
        assert_eq!(meta.url, LINK);
        assert_eq!(meta.name.as_deref(), Some("ASICS Core Jacket"));
        assert_eq!(
            meta.description.as_deref(),
            Some("Size M · ASICS 2012D180-001")
        );
        assert!(meta.image_url.is_none() && meta.price_cents.is_none() && meta.currency.is_none());

        for (from, to) in [
            ("https:", "http:"),
            ("www.asics.com", "www.asics.com.example.org"),
            ("www.asics.com", "user@www.asics.com"),
            ("www.asics.com", "www.asics.com:8443"),
            ("en-es", "en-us"),
            ("asics-core-jacket", "asics%2Fjacket"),
            ("/p/", "/search/"),
            ("2012D180-001", "invalid"),
            ("?size=M", ""),
            ("size=M", "size=M&size=L"),
            ("size=M", "size=%3Cimg%3E"),
        ] {
            let url = Url::parse(&LINK.replace(from, to)).unwrap();
            assert!(ProductLink::parse(&url).is_none(), "{url}");
        }
    }

    #[test]
    fn canonical_redirect_restores_only_size_and_only_for_the_same_product() {
        let url = Url::parse(&format!("{LINK}&ref=private")).unwrap();
        let link = ProductLink::parse(&url).unwrap();
        let mut canonical = Url::parse(&LINK.replace("size=M", "lang=en")).unwrap();
        link.restore_size(&mut canonical);
        assert_eq!(canonical.query(), Some("lang=en&size=M"));
        for target in [
            LINK.replace("size=M", "size=L"),
            LINK.replace("www.asics.com", "other.example")
                .replace("?size=M", ""),
            LINK.replace("001.html?size=M", "200.html"),
        ] {
            let mut destination = Url::parse(&target).unwrap();
            link.restore_size(&mut destination);
            assert_eq!(destination.as_str(), target);
        }
    }
}
