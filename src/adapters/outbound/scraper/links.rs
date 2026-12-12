//! Product links shared by store apps. Do not fetch a second URL after a denial.
use url::Url;

use super::amazon::{classify_amazon_host, is_amazon_shortener_url};
use super::generic::{
    MAX_EXTRACTED_NAME_LEN, MAX_EXTRACTED_SITE_LEN, humanize_url_slug, percent_decode_utf8,
};
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::rules::MAX_URL_LEN;

/// Some share sheets append "/&utm_…" to a path instead of starting a query.
/// Repair that exact case only. Ordinary queries may contain variants, required
/// signatures and even duplicate keys, so preserve them byte for byte.
pub(super) fn clean_share_link(url: &Url) -> Url {
    let mut result = url.clone();
    if url.query().is_none()
        && let Some((path, tail)) = url.path().rsplit_once("/&")
        && !path.is_empty()
        && tail.split('&').all(|pair| {
            pair.split_once('=').is_some_and(|(key, value)| {
                matches!(
                    key,
                    "utm_medium"
                        | "utm_campaign"
                        | "utm_source"
                        | "utm_content"
                        | "utm_term"
                        | "utm_id"
                ) && !value.is_empty()
                    && !value.contains('/')
            })
        })
    {
        result.set_path(&format!("{path}/"));
    }
    result
}

pub(super) fn interstitial(title: &str) -> bool {
    let title = title
        .split(" | ")
        .next()
        .unwrap_or(title)
        .trim_end_matches(['.', '!', '…', ' '])
        .to_ascii_lowercase();
    // A gate may append a shop name. Restrict dash matching to explicit
    // denial messages so titles such as "Forbidden - A Novel" still work.
    let prefix = [" - ", " – ", " — "]
        .into_iter()
        .find_map(|sep| title.split_once(sep).map(|(prefix, _)| prefix))
        .unwrap_or(&title);
    matches!(
        prefix,
        "access denied"
            | "acceso denegado"
            | "403 forbidden"
            | "service unavailable"
            | "request rejected"
            | "security check"
            | "checking your browser"
            | "verify you are human"
            | "robot check"
    ) || matches!(
        title.as_str(),
        "forbidden"
            | "just a moment"
            | "please wait"
            | "pardon our interruption"
            | "attention required"
            | "enable javascript"
            | "loading"
    )
}

fn reference(part: &str) -> bool {
    let digits = part
        .strip_prefix(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(part);
    (5..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// A legible product slug plus a catalog reference or explicit product route
/// is enough to offer a draft. Never turn arbitrary URL parameters or an
/// opaque share token into text, a price, or an image.
pub(super) fn draft(url: &Url) -> Option<ExtractedPresentMetadata> {
    if url.as_str().len() > MAX_URL_LEN
        || !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || classify_amazon_host(url).is_some()
        || is_amazon_shortener_url(url)
    {
        return None;
    }
    let site = url.host_str()?.trim_start_matches("www.");
    if site.len() > MAX_EXTRACTED_SITE_LEN
        || url.path_segments()?.any(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                "account"
                    | "auth"
                    | "login"
                    | "reset"
                    | "reset-password"
                    | "password-reset"
                    | "verify"
                    | "invite"
            )
        })
    {
        return None;
    }
    let mut path = url.path().trim_end_matches('/').rsplit('/');
    let last = path.next()?;
    let last = last.strip_suffix(".html").unwrap_or(last);
    let (slug, code) = if reference(last) {
        (path.next()?, Some(last))
    } else if let Some((code, slug)) = last.split_once('-').filter(|(id, _)| reference(id)) {
        (slug, Some(code))
    } else if let Some((slug, code)) = last.rsplit_once('-').filter(|(_, id)| reference(id)) {
        (slug, Some(code))
    } else {
        (last, None)
    };
    let product_route = matches!(
        path.next()?,
        "product" | "products" | "item" | "items" | "p"
    );
    if code.is_none() && !product_route {
        return None;
    }
    let decoded = percent_decode_utf8(slug);
    let mut words = 0;
    let mut has_word = false;
    for word in decoded.split(['-', '_', '+', ' ']) {
        if word.is_empty() || !word.chars().all(char::is_alphanumeric) {
            return None;
        }
        words += usize::from(word.chars().any(char::is_alphabetic));
        has_word |= word.chars().all(char::is_alphabetic);
    }
    if !has_word
        || uuid::Uuid::try_parse(&decoded).is_ok()
        || (words < 2 && !(product_route && code.is_some()))
    {
        return None;
    }
    let name = humanize_url_slug(slug)?;
    if name.chars().count() > MAX_EXTRACTED_NAME_LEN {
        return None;
    }
    Some(ExtractedPresentMetadata {
        link_only: true,
        url: url.to_string(),
        name: Some(name),
        description: Some(code.map_or_else(|| site.to_owned(), |id| format!("{site} · {id}"))),
        site_name: Some(site.to_owned()),
        image_url: None,
        price_cents: None,
        currency: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::rules::validate_present_input;

    #[test]
    fn only_a_misplaced_tracking_suffix_is_removed() {
        let base = "https://shop.example/gifts/A1234567-blue-bird/";
        let link = Url::parse(&format!("{base}&utm_medium=app&utm_source=share#blue")).unwrap();
        assert_eq!(clean_share_link(&link).as_str(), format!("{base}#blue"));
        for tail in [
            "&utm_source=app&sku=red",
            "&utm_medium=app/more",
            "&utm_source=",
            "&utm_source=app?variant=blue",
            "?variant=a%20b&variant=c&utm_source=app&signature=a%2Bb%2Fc",
        ] {
            let url = Url::parse(&format!("{base}{tail}")).unwrap();
            assert_eq!(clean_share_link(&url), url);
        }
    }

    #[test]
    fn supported_link_shapes_make_editable_drafts_without_inventing_store_fields() {
        for (path, name, suffix) in [
            (
                "es/es/wooden-jewellery-box-l46123456?pelement=1100",
                "Wooden Jewellery Box",
                " · l46123456",
            ),
            (
                "toys/A12345678-wild-animals/",
                "Wild Animals",
                " · A12345678",
            ),
            (
                "shirts/football-shirt-kit/462000/?feed=6",
                "Football Shirt Kit",
                " · 462000",
            ),
            (
                "products/caf%C3%A9-en-grano?variant=12",
                "Café En Grano",
                "",
            ),
            ("products/kettle-a70000", "Kettle", " · a70000"),
        ] {
            let url = Url::parse(&format!("https://www.shop.example/{path}")).unwrap();
            let data = draft(&url).unwrap();
            assert!(data.link_only);
            assert_eq!(data.url, url.as_str());
            assert_eq!(data.name.as_deref(), Some(name));
            assert_eq!(data.description, Some(format!("shop.example{suffix}")));
            assert_eq!(data.image_url, None);
            assert_eq!(data.price_cents, None);
            assert_eq!(data.currency, None);
            validate_present_input(
                name,
                data.description.as_ref().unwrap(),
                &data.url,
                None,
                None,
            )
            .unwrap();
        }
    }

    #[test]
    fn ambiguous_and_unsafe_links_do_not_generate_drafts() {
        for raw in [
            "https://shop.example/",
            "https://shop.example/help/long-returns-policy",
            "https://shop.example/products/5qzX7EgC?utm_content=made-up-name",
            "https://shop.example/products/572347",
            "https://shop.example/products/4aa62e95-a280-43d9-a892-5ac98c480886",
            "https://shop.example/reset/user-password/63497123",
            "https://shop.example/products/blue%2Fgreen-bowl",
            "https://shop.example/products/bowl%0ablue-glass",
            "https://shop.example/p/blue---bowl",
            "https://shop.example/2026/12/123456",
            "https://user@shop.example/products/blue-bowl",
            "https://www.amazon.es/products/blue-bowl",
            "https://amzn.eu/products/blue-bowl",
        ] {
            assert!(draft(&Url::parse(raw).unwrap()).is_none(), "{raw}");
        }
    }
}
