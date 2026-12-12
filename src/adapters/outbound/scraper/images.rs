//! Resolve product photos from the page itself. Never request an image during extraction.
use std::sync::LazyLock;

use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use url::Url;

use super::generic::{MAX_IMAGE_URL_LEN, auxiliary, decode_basic_html_entities, product_owner};
use super::image_policy::{BestImage, rank};
use super::ssrf::validate_url_precheck;

static IMAGE_TAGS: LazyLock<Option<Selector>> = LazyLock::new(|| {
    Selector::parse(
        "meta[content], [itemprop][content], link[rel~=image_src i], link[itemprop], img",
    )
    .ok()
});
const MICRODATA: u8 = 5;

/// Check each candidate *before* selecting it. Otherwise a private address or
/// placeholder can mask a perfectly good later photo, even after sanitization.
pub(super) fn resolve(raw: &str, base: &Url) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > MAX_IMAGE_URL_LEN
        || raw.starts_with(['#', '?'])
        || raw.contains(['{', '}', '<', '>'])
        || raw.chars().any(char::is_control)
        || ["undefined", "null", "none"]
            .iter()
            .any(|s| raw.eq_ignore_ascii_case(s))
    {
        return None;
    }
    let url = base.join(raw).ok()?;
    // The fetcher already checked the page origin, including the opt-in local
    // store used in tests. Never extend that exception to a different origin.
    let same_origin = url.origin() == base.origin();
    validate_url_precheck(&url, same_origin, false).ok()?;
    if (url.scheme() == "http" && !same_origin)
        || (same_origin && url.path() == base.path() && url.query() == base.query())
        || (url.path() == "/" && url.query().is_none())
    {
        return None;
    }
    let file = url
        .path_segments()?
        .next_back()?
        .to_ascii_lowercase()
        .replace('_', "-");
    let stem = file.split('.').next()?;
    if matches!(
        stem,
        "logo"
            | "favicon"
            | "blank"
            | "pixel"
            | "spacer"
            | "transparent"
            | "1x1"
            | "grey-pixel"
            | "transparent-pixel"
            | "tracking-pixel"
    ) || stem.starts_with("logo-")
        || stem.ends_with("-logo")
        || ["placeholder", "no-image", "noimage"]
            .iter()
            .any(|s| stem.contains(s))
    {
        return None;
    }
    Some(url.into())
}

/// Handle a Product's image field, including arrays of ImageObjects. Script
/// text, unlike HTML attributes, has not yet been entity-decoded.
pub(super) fn from_json(value: &Value, base: &Url) -> Option<String> {
    fn visit(value: &Value, base: &Url, depth: u8, budget: &mut usize) -> Option<String> {
        if depth > 8 || *budget == 0 {
            return None;
        }
        *budget -= 1;
        match value {
            Value::String(s) => resolve(&decode_basic_html_entities(s), base),
            Value::Array(values) => values
                .iter()
                .take(32)
                .find_map(|v| visit(v, base, depth + 1, budget)),
            Value::Object(obj) => ["contentUrl", "url", "src", "thumbnailUrl"]
                .iter()
                .filter_map(|key| obj.get(*key))
                .find_map(|v| visit(v, base, depth + 1, budget))
                .or_else(|| {
                    // Skip graph identifiers with unresolved fragments.
                    let id = obj.get("@id")?.as_str().filter(|s| !s.contains('#'))?;
                    resolve(&decode_basic_html_entities(id), base)
                }),
            _ => None,
        }
    }
    let mut budget = 128;
    visit(value, base, 0, &mut budget)
}

fn element_url(el: ElementRef<'_>, base: &Url) -> Option<String> {
    match el.value().name() {
        "img" => photo_url(el, base),
        "link" => resolve(el.attr("href")?, base),
        _ => resolve(el.attr("content")?, base),
    }
}

/// A selected SKU's explicit image is more specific than page-wide defaults.
pub(super) fn from_selected_product(product: ElementRef<'_>, base: &Url) -> Option<String> {
    product
        .select(IMAGE_TAGS.as_ref()?)
        .take(64)
        .filter(|el| image_property(*el) && product_owner(*el) == Some(product))
        .filter(|el| photo_score(*el, None, true) > 0)
        .find_map(|el| element_url(el, base))
}

pub(super) fn from_document(
    document: &Html,
    base: &Url,
    product_name: Option<&str>,
    product: Option<ElementRef<'_>>,
) -> Option<String> {
    let mut best = BestImage::new();
    for el in document.select(IMAGE_TAGS.as_ref()?).take(256) {
        if let Some(owner) = product_owner(el)
            && Some(owner) != product
        {
            continue;
        }
        let tier = match el.value().name() {
            "img" if !best.could_improve(MICRODATA) => continue,
            "img" => photo_score(el, product_name, image_property(el)),
            "link" if has_token(el, "rel", "image_src") => 4,
            _ if image_property(el) => photo_score(el, None, true),
            "meta" => ["property", "name"]
                .iter()
                .filter_map(|attr| el.attr(attr))
                .map(|key| match key.trim().to_ascii_lowercase().as_str() {
                    "og:image:secure_url" => 9,
                    "og:image:url" => 8,
                    "og:image" => 7,
                    "twitter:image" | "twitter:image:src" => 6,
                    "image" => 1,
                    _ => 0,
                })
                .max()
                .unwrap_or(0),
            _ => 0,
        };
        // Prefer HTTPS within a tier. Some stores list an HTTP photo first.
        if best.could_improve(tier) {
            let url = element_url(el, base);
            let secure = url.as_deref().is_some_and(|s| s.starts_with("https://"));
            best.consider(rank(tier, secure), url);
        }
    }
    best.into_url()
}

fn has_token(el: ElementRef<'_>, attr: &str, token: &str) -> bool {
    el.attr(attr).filter(|s| s.len() <= 512).is_some_and(|s| {
        s.split_ascii_whitespace()
            .any(|t| t.eq_ignore_ascii_case(token))
    })
}

/// An ImageObject can put its URL on a child meta, link or img. Keep ordinary
/// product, brand and offer URLs out of this fallback.
fn image_property(el: ElementRef<'_>) -> bool {
    has_token(el, "itemprop", "image")
        || ((has_token(el, "itemprop", "contentUrl") || has_token(el, "itemprop", "url"))
            && el
                .ancestors()
                .take(8)
                .filter_map(ElementRef::wrap)
                .find(|parent| parent.attr("itemscope").is_some())
                .is_some_and(|scope| has_token(scope, "itemprop", "image")))
}

/// Do not use the first arbitrary page image (often a logo, ad or tracking
/// pixel). Look for a product gallery, explicit microdata or the main visual.
fn photo_score(img: ElementRef<'_>, product_name: Option<&str>, microdata: bool) -> u8 {
    let dimension = |attr| img.attr(attr).and_then(|v| v.parse::<u32>().ok());
    if [dimension("width"), dimension("height")]
        .into_iter()
        .flatten()
        .any(|n| n <= 16)
    {
        return 0;
    }
    let mut photo = false;
    let mut main = false;
    for el in std::iter::once(img).chain(img.ancestors().take(12).filter_map(ElementRef::wrap)) {
        if auxiliary(el)
            || has_token(el, "itemprop", "logo")
            || el.attr("itemtype").is_some_and(|s| {
                s.ends_with("/Organization") || s.ends_with("/Person") || s.ends_with("/Brand")
            })
        {
            return 0;
        }
        main |= el.value().name() == "main" || has_token(el, "role", "main");
        for marker in ["id", "class", "data-testid"]
            .iter()
            .filter_map(|a| el.attr(a))
        {
            if marker.len() > 512 {
                continue;
            }
            let marker = marker.to_ascii_lowercase().replace(['-', '_'], "");
            photo |= marker.split_ascii_whitespace().any(|token| {
                token.contains("mainimage")
                    || ((token.contains("product") || token.starts_with("pdp"))
                        && ["image", "photo", "media", "gallery"]
                            .iter()
                            .any(|s| token.contains(s)))
            });
        }
    }
    if microdata {
        MICRODATA
    } else if let Some(name) = product_name.filter(|s| !s.trim().is_empty())
        && img.attr("alt").is_some_and(|s| {
            let title = name.split(" | ").next().unwrap_or(name);
            s.trim().eq_ignore_ascii_case(name.trim())
                || s.trim().eq_ignore_ascii_case(title.trim())
        })
    {
        4
    } else if photo {
        3
    } else if main
        && (has_token(img, "fetchpriority", "high")
            || (dimension("width").is_some_and(|n| n >= 300)
                && dimension("height").is_some_and(|n| n >= 300)))
    {
        2
    } else {
        0
    }
}

fn photo_url(img: ElementRef<'_>, base: &Url) -> Option<String> {
    let responsive = |el: ElementRef<'_>| {
        ["data-srcset", "data-lazy-srcset", "srcset"]
            .iter()
            .filter_map(|a| el.attr(a))
            .find_map(|set| from_srcset(set, base))
    };
    // Sources belong to the following img. Do not rescan them for every img
    // in a malformed picture with multiple fallback elements.
    if img
        .parent()
        .and_then(ElementRef::wrap)
        .is_some_and(|p| p.value().name() == "picture")
        && let Some(url) = img
            .prev_siblings()
            .take(32)
            .filter_map(ElementRef::wrap)
            .take_while(|child| child.value().name() != "img")
            .filter(|child| child.value().name() == "source")
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .find_map(responsive)
    {
        return Some(url);
    }
    responsive(img).or_else(|| {
        [
            "data-zoom-image",
            "data-large_image",
            "data-original",
            "data-src",
            "data-lazy-src",
            "src",
        ]
        .iter()
        .filter_map(|a| img.attr(a))
        .find_map(|v| resolve(v, base))
    })
}

/// A comma is legal *inside* a URL (e.g. CDN transforms and data URLs).
/// Only split after the URL token so a data payload cannot become a path.
fn from_srcset(mut set: &str, base: &Url) -> Option<String> {
    if set.len() > 16 * 1024 {
        return None;
    }
    let mut best = BestImage::new();
    for _ in 0..32 {
        set = set.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if set.is_empty() {
            break;
        }
        let (url, rest) = set
            .split_once(|c: char| c.is_ascii_whitespace())
            .unwrap_or((set, ""));
        let (descriptor, remaining) = if url.ends_with(',') {
            ("", rest)
        } else {
            rest.split_once(',').unwrap_or((rest, ""))
        };
        set = remaining;
        let descriptor = descriptor.trim();
        let score = if let Some(width) = descriptor.strip_suffix('w') {
            width.parse::<u32>().unwrap_or(0)
        } else if let Some(density) = descriptor.strip_suffix('x') {
            density
                .parse::<f32>()
                .ok()
                .filter(|x| x.is_finite())
                .map_or(0, |x| (x * 1000.) as u32)
        } else if descriptor.is_empty() {
            1000 // implicit 1x
        } else {
            0
        };
        if score > best.score() {
            best.consider(score, resolve(url.trim_end_matches(','), base));
        }
    }
    best.into_url()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn page() -> Url {
        Url::parse("https://store.example/products/jacket").unwrap()
    }

    fn photo(html: &str) -> Option<String> {
        from_document(&Html::parse_document(html), &page(), None, None)
    }

    #[test]
    fn product_arrays_skip_invalid_urls_and_resolve_image_objects() {
        let image = json!([
            "#image", "/", "https://127.0.0.1/p.png", "http://169.254.169.254/t",
            "data:image/png;base64,abc", "javascript:void(0)", "/img/no_image.png",
            {"url": "https://user:pass@store.example/p.jpg"},
            {"@type": "ImageObject", "url": "/photo-page",
             "contentUrl": "//cdn.example/photos/A42?size=1200&amp;variant=red"},
            "/later.png"
        ]);
        assert_eq!(
            from_json(&image, &page()).as_deref(),
            Some("https://cdn.example/photos/A42?size=1200&variant=red")
        );
        let image = json!({"contentUrl": "file:///tmp/no", "url": "../photo.webp"});
        assert_eq!(
            from_json(&image, &page()).as_deref(),
            Some("https://store.example/photo.webp")
        );
        let image = json!([{"@id": "https://store.example/other#photo"}, "/google-pixel.jpg"]);
        assert_eq!(
            from_json(&image, &page()).as_deref(),
            Some("https://store.example/google-pixel.jpg")
        );
    }

    #[test]
    fn repeated_social_images_choose_first_usable_secure_candidate() {
        let html = r#"
            <meta property="og:image" content="http://cdn.example/jacket.jpg">
            <meta property="og:image:secure_url" content="https://internal.local/jacket.jpg">
            <meta property="og:image:secure_url" content="/logo_x70.png">
            <meta property="og:image:secure_url" content="//cdn.example/jacket.jpg?v=1&amp;size=xl">
            <meta property="og:image:secure_url" content="//cdn.example/back.jpg">
            <meta name="twitter:image" content="/preview.png">
        "#;
        assert_eq!(
            photo(html).as_deref(),
            Some("https://cdn.example/jacket.jpg?v=1&size=xl")
        );
        let html = r#"<meta property="og:image" content="http://cdn.example/photo">
                      <meta name="OG:IMAGE" content="https://cdn.example/photo">"#;
        assert_eq!(photo(html).as_deref(), Some("https://cdn.example/photo"));
    }

    #[test]
    fn supports_other_image_metadata_and_lazy_product_photos() {
        for html in [
            r#"<link rel="image_src" href="../coat.avif">"#,
            r#"<meta itemprop="image" content="/coat.avif">"#,
            r#"<span itemprop="image" content="/coat.avif"></span>"#,
            r#"<link itemprop="image" href="/coat.avif">"#,
            r#"<div itemscope itemprop="image" itemtype="https://schema.org/ImageObject">
                   <meta itemprop="contentUrl" content="/coat.avif">
               </div>"#,
            r#"<meta name="twitter:image:src" content="/coat.avif">"#,
            r#"<img itemprop="image" src="/placeholder.png" data-src="/coat.avif">"#,
            r#"<div class="product-gallery"><img data-lazy-src="/coat.avif"></div>"#,
            r#"<img class="product-single__photo" data-src="/coat_{width}.jpg" src="/coat.avif">"#,
            r#"<main><img width="720" height="960" src="/coat.avif"></main>"#,
        ] {
            assert_eq!(
                photo(html).as_deref(),
                Some("https://store.example/coat.avif"),
                "{html}"
            );
        }
    }

    #[test]
    fn matching_alt_text_identifies_an_otherwise_unmarked_product_photo() {
        let doc = Html::parse_document(
            r#"
            <img src="/brand.png" alt="Store">
            <img src="/sale.png" alt="Cotton jacket on sale">
            <img src="/coat.avif" alt="Cotton Jacket">"#,
        );
        assert_eq!(from_document(&doc, &page(), None, None), None);
        assert_eq!(
            from_document(&doc, &page(), Some("Cotton jacket"), None).as_deref(),
            Some("https://store.example/coat.avif")
        );
    }

    #[test]
    fn responsive_photos_preserve_cdn_commas_and_skip_invalid_larger_candidates() {
        let html = r#"<picture class="product__media">
            <source type="image/webp" data-srcset="data:image/gif;base64,abc 200w,
                 /small.webp 400w, //cdn.example/resize=w:1200,h:1600/coat.webp 1200w,
                 http://[::1]/private 2000w">
            <img src="/thumb.jpg">
        </picture>"#;
        assert_eq!(
            photo(html).as_deref(),
            Some("https://cdn.example/resize=w:1200,h:1600/coat.webp")
        );
        assert_eq!(
            from_srcset("/small.png 1x, /large.png 2x, /tiny.png 0.5x", &page()).as_deref(),
            Some("https://store.example/large.png")
        );
        assert_eq!(
            from_srcset("/normal.png, /small.png 0.5x", &page()).as_deref(),
            Some("https://store.example/normal.png")
        );
        assert_eq!(
            from_srcset("data:image/gif;base64,opaque 1x, /bad.png NaNx", &page()),
            None
        );
    }

    #[test]
    fn excludes_unrelated_images_and_limits_candidate_work() {
        let html = r#"<header><img class="main-image" src="/brand.png"></header>
            <main><img fetchpriority="high" src="/pixel.gif">
              <div itemscope itemprop="offers"><link itemprop="url" href="/unrelated"></div>
              <div itemtype="https://schema.org/Organization"><meta itemprop="image" content="/brand.png"></div>
              <img src="/user.jpg"><img itemprop="image" width="1" src="/analytics">
              <section class="recommendations"><img class="product-image" src="/other.jpg"></section>
            </main>"#;
        assert_eq!(photo(html), None);
        assert_eq!(from_srcset(&"a".repeat(16 * 1024 + 1), &page()), None);
        assert_eq!(resolve(&format!("/{}", "a".repeat(2048)), &page()), None);
        let local = Url::parse("http://127.0.0.1:8080/product").unwrap();
        assert_eq!(
            resolve("/item.jpg", &local).as_deref(),
            Some("http://127.0.0.1:8080/item.jpg")
        );
        assert_eq!(resolve("http://127.0.0.1:8081/secret", &local), None);
    }
}
