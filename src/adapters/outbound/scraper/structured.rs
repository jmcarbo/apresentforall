//! Read only declarative product data. Never execute scripts or fetch graph references.
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use scraper::{ElementRef, Html, Selector};
use serde_json::Value;
use url::Url;

use super::asics::ProductLink;
use super::generic::{
    clean_non_empty, declared_price, decode_basic_html_entities, json_ld_description,
    normalize_currency, parse_price_to_cents_with_locale,
};
use super::{images, origins};
use crate::domain::rules::{MAX_PRICE_CENTS, MAX_URL_LEN};

static SCRIPTS: LazyLock<Option<Selector>> = LazyLock::new(|| Selector::parse("script[type]").ok());
static CANONICAL: LazyLock<Option<Selector>> =
    LazyLock::new(|| Selector::parse("link[rel~=canonical i][href]").ok());
// Preserve the original aggregate budget (8 × 64 KiB), allowing a single large catalog.
const MAX_JSON_BYTES: usize = 512 * 1024;
const MAX_SCRIPTS: usize = 16;
const MAX_NODES: usize = 256;
const MAX_DEPTH: usize = 12;

pub(super) type Price = (u64, Option<String>);

#[derive(Default)]
pub(super) struct Product {
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) image: Option<String>,
    pub(super) fallback_image: Option<String>,
    pub(super) price: Option<Price>,
    pub(super) variant: Option<String>,
}

impl Product {
    pub(super) fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.description.is_none()
            && self.image.is_none()
            && self.price.is_none()
    }

    /// Only a uniquely selected variant may override its parent. In particular,
    /// never fill gaps by taking fields from other products or sibling offers.
    fn apply_variant(&mut self, variant: Product) {
        self.name = variant.name.or(self.name.take());
        self.description = variant.description.or(self.description.take());
        self.image = variant.image.or(self.image.take());
        self.price = variant.price.or(self.price.take());
        self.variant = variant.variant;
    }
}

pub(super) fn extract(
    document: &Html,
    page: &Url,
    image_base: &Url,
    asics: Option<&ProductLink<'_>>,
    social_price: Option<&Price>,
) -> Product {
    let Some(selector) = SCRIPTS.as_ref() else {
        return Product::default();
    };
    let page = Page::new(page, Some(document));
    let mut remaining = MAX_JSON_BYTES;
    let mut documents = Vec::new();
    let mut asics_variant = None;
    let mut asics_group = None;
    let mut catalogs = Vec::new();
    let scripts = document.select(selector).filter_map(|el| {
        let mime = el.attr("type")?.split(';').next()?.trim();
        let linked = mime.eq_ignore_ascii_case("application/ld+json");
        let catalog = mime.eq_ignore_ascii_case("application/json")
            && (el.attr("data-product-json").is_some()
                || el
                    .attr("id")
                    .is_some_and(|id| id.starts_with("ProductJson") || id == "__NEXT_DATA__"));
        (linked || catalog).then_some((el, linked))
    });
    for (script, linked) in scripts.take(MAX_SCRIPTS) {
        if !linked {
            // Defer page state so it cannot consume the JSON-LD byte budget.
            catalogs.push(script);
            continue;
        }
        let Some(mut value) = read_json(script, &mut remaining) else {
            continue;
        };
        // ASICS advertises sizes separately. The remaining group is a
        // fallback, never a replacement for the page-level Product.
        if let Some(link) = asics
            && value.get("@type").and_then(Value::as_str) == Some("ProductGroup")
            && value.get("hasVariant").is_some()
        {
            if let Some(selected) = link.take_variant(&mut value) {
                asics_variant = Some(selected);
            }
            if page.identity(&value) != Identity::Other {
                asics_group.get_or_insert(value);
            }
        } else {
            documents.push(value);
        }
    }

    let mut graph = Graph::default();
    for doc in &documents {
        graph.add(doc, false, 0);
    }
    let mut result = Product::default();
    let primary = graph.primary(&page).or(asics_group.as_ref());
    if let Some(item) = primary {
        result = graph.read(item, &page, image_base);
        if asics.is_none()
            && let Some(selected) = graph.variant(item, &page, image_base)
        {
            result.apply_variant(selected);
        }
    }

    if let Some(selected) = asics_variant {
        let mut variant = graph.read(&selected, &page, image_base);
        variant.variant = text(&selected, "color");
        result.apply_variant(variant);
    } else if asics.is_none() && (page.selection.is_some() || result.image.is_none()) {
        for script in catalogs {
            let Some(value) = read_json(script, &mut remaining) else {
                continue;
            };
            let next_data = script.attr("id") == Some("__NEXT_DATA__");
            if !next_data
                && let Some(selection) = &page.selection
                && let Some(variant) =
                    catalog_variant(&value, page.url, selection, image_base, social_price)
            {
                result.apply_variant(variant);
                break;
            }
            if result.image.is_none()
                && (page.selection.is_none() || next_data)
                && let Some(item) = catalog_product(&value, &page, image_base)
            {
                if result.is_empty() {
                    result = item;
                } else {
                    result.image = item.image;
                }
                if page.selection.is_none() && result.image.is_some() {
                    break;
                }
            }
        }
    }
    if result.image.is_none()
        && let Some(item) = primary
    {
        result.fallback_image = graph.page_image(item, &page, image_base);
    }
    result
}

fn read_json(script: ElementRef<'_>, remaining: &mut usize) -> Option<Value> {
    let len = script.text().map(str::len).sum::<usize>();
    if len == 0 || len > *remaining {
        return None;
    }
    *remaining -= len;
    let raw: String = script.text().collect();
    serde_json::from_str(raw.trim().trim_start_matches('\u{feff}')).ok()
}

fn text(item: &Value, key: &str) -> Option<String> {
    let value = item.get(key)?.as_str()?;
    clean_non_empty(&decode_basic_html_entities(value))
}

pub(super) fn product_kind(s: &str) -> bool {
    let name = s.trim_end_matches('/').rsplit('/').next().unwrap_or(s);
    [
        "Product",
        "ProductGroup",
        "ProductModel",
        "IndividualProduct",
        "Book",
    ]
    .iter()
    .any(|kind| name.eq_ignore_ascii_case(kind))
}

fn product_type(value: &Value) -> bool {
    value.get("@type").is_some_and(|kind| {
        entries(kind)
            .iter()
            .take(16)
            .any(|t| t.as_str().is_some_and(product_kind))
    })
}

/// Some themes emit both a stub and a detailed declaration. Pick one
/// complete record only when they identify the same item, never mix fields.
fn richer_duplicate(candidate: &Value, current: &Value) -> bool {
    let present = |item: &Value, key: &str| {
        item.get(key)
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
    };
    let fields = |item: &Value| {
        ["description", "image", "offers"]
            .iter()
            .filter(|key| present(item, key))
            .count()
    };
    present(candidate, "name")
        && ["url", "@id", "sku"]
            .iter()
            .any(|key| present(candidate, key))
        && ["name", "url", "@id", "sku", "@type"]
            .iter()
            .all(|key| candidate.get(*key) == current.get(*key))
        && fields(candidate) > fields(current)
}

#[derive(Default)]
struct Graph<'a> {
    nodes: Vec<(&'a Value, bool)>,
    by_id: HashMap<&'a str, &'a Value>,
}

impl<'a> Graph<'a> {
    /// Walk page roots, explicit main entities and JSON-LD graphs only.
    /// Related products, recommendation carousels and brand logos stay out.
    fn add(&mut self, value: &'a Value, main: bool, depth: usize) {
        if depth > MAX_DEPTH || self.nodes.len() >= MAX_NODES {
            return;
        }
        match value {
            Value::Array(values) => {
                for child in values.iter().take(MAX_NODES) {
                    self.add(child, main, depth + 1);
                }
            }
            Value::Object(object) => {
                self.nodes.push((value, main));
                if object.len() > 1
                    && let Some(id) = value.get("@id").and_then(Value::as_str)
                {
                    self.by_id.entry(id).or_insert(value);
                }
                if let Some(entity) = object.get("mainEntity") {
                    self.add(entity, true, depth + 1);
                }
                if let Some(graph) = object.get("@graph") {
                    self.add(graph, false, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// Only follow exact, in-document references one hop. Cycles cannot recurse.
    fn resolve<'v>(&'v self, value: &'v Value) -> &'v Value {
        if value.as_object().is_some_and(|obj| obj.len() == 1)
            && let Some(id) = value.get("@id").and_then(Value::as_str)
            && let Some(target) = self.by_id.get(id)
        {
            return target;
        }
        value
    }

    fn primary(&self, page: &Page<'_>) -> Option<&Value> {
        // Only consider page products. A variant declared as a separate graph
        // node still belongs to its group, even without an explicit mainEntity.
        let products: Vec<_> = self
            .nodes
            .iter()
            .map(|(value, main)| (self.resolve(value), *main))
            .filter(|(value, _)| product_type(value))
            .filter_map(|(item, main)| {
                let identity = page.identity(item);
                // An explicit choice outranks a generic mainEntity.
                let rank = (identity == Identity::Selected, main, identity);
                (identity != Identity::Other).then_some((item, rank))
            })
            .collect();
        let children: HashSet<_> = products
            .iter()
            .filter_map(|(item, _)| item.get("hasVariant"))
            .flat_map(|items| entries(items).iter().take(MAX_NODES))
            .filter_map(|child| child.get("@id")?.as_str())
            .collect();
        products
            .into_iter()
            .filter(|(item, _)| {
                !item
                    .get("@id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| children.contains(id))
            })
            .reduce(|best, item| {
                if item.1 > best.1 || (item.1 == best.1 && richer_duplicate(item.0, best.0)) {
                    item
                } else {
                    best
                }
            })
            .map(|(value, _)| value)
    }

    fn variant(&self, parent: &Value, page: &Page<'_>, base: &Url) -> Option<Product> {
        let items = entries(parent.get("hasVariant")?);
        if items.len() > MAX_NODES {
            return None;
        }
        let mut matches = items
            .iter()
            .map(|item| self.resolve(item))
            .filter(|item| product_type(item))
            .filter(|item| match page.identity(item) {
                Identity::Selected => true,
                Identity::Page => page.selection.is_none(),
                Identity::Unknown => page.selection.is_none() && items.len() == 1,
                Identity::Other => false,
            });
        let winner = matches.next()?;
        let Some(second) = matches.next() else {
            return Some(self.read(winner, page, base));
        };
        // A style page may list one offer per size. Use a shared price only
        // when all matching sizes explicitly agree, without picking a size.
        if page.selection.is_some() {
            return None;
        }
        let price = |item: &Value| {
            let [offer] = entries(item.get("offers")?) else {
                return None;
            };
            let currency = normalize_currency(offer.get("priceCurrency")?.as_str()?)?;
            offer_amount(offer, Some(&currency), true)
        };
        let common = price(winner)?;
        std::iter::once(second)
            .chain(matches)
            .all(|item| price(item).as_ref() == Some(&common))
            .then_some(Product {
                price: Some(common),
                ..Product::default()
            })
    }

    /// Only a page for this exact selection whose main entity is the
    /// chosen product may supply a last-resort photo. Never fetch graph IDs.
    fn page_image(&self, item: &Value, page: &Page<'_>, base: &Url) -> Option<String> {
        let mut pages = self.nodes.iter().filter_map(|(node, _)| {
            let image = node.get("primaryImageOfPage")?;
            let kind = node.get("@type")?.as_str()?.rsplit('/').next()?;
            if !matches!(kind, "WebPage" | "ItemPage")
                || !std::ptr::eq(self.resolve(node.get("mainEntity")?), item)
            {
                return None;
            }
            if page.selection.is_some() {
                let raw = node.get("url").or_else(|| node.get("@id"))?.as_str()?;
                if !page.explicit_selection(raw) || page.identity(node) != Identity::Selected {
                    return None;
                }
            } else if page.identity(node) != Identity::Page {
                return None;
            }
            Some(self.resolve(image))
        });
        let image = pages.next()?;
        if pages.next().is_some()
            || image.get("@type").is_some_and(|kind| {
                kind.as_str().and_then(|s| s.rsplit('/').next()) != Some("ImageObject")
            })
        {
            return None;
        }
        // A graph ID is not a photo URL. Accept one literal image address
        // or a resolved object with an explicit URL, never arbitrary arrays.
        let address = image
            .as_str()
            .or_else(|| image.get("contentUrl")?.as_str())
            .or_else(|| image.get("url")?.as_str())?;
        images::resolve(&decode_basic_html_entities(address), base)
    }

    fn read(&self, item: &Value, page: &Page<'_>, base: &Url) -> Product {
        let offer = item
            .get("offers")
            .and_then(|offers| self.offer(offers, page, None, 0))
            .unwrap_or_default();
        let image = |image: &Value| {
            entries(image)
                .iter()
                .take(32)
                .find_map(|value| images::from_json(self.resolve(value), base))
        };
        Product {
            name: text(item, "name"),
            description: item
                .get("description")
                .and_then(Value::as_str)
                .and_then(json_ld_description),
            image: offer
                .selected_image
                .and_then(image)
                .or_else(|| item.get("image").and_then(image))
                .or_else(|| {
                    // Some stores put the only photo on the product's sole
                    // Offer. An unqualified offer never overrides the product.
                    let [single] = entries(item.get("offers")?) else {
                        return None;
                    };
                    let single = self.resolve(single);
                    match page.identity(single) {
                        Identity::Page | Identity::Unknown => image(single.get("image")?),
                        _ => None,
                    }
                }),
            fallback_image: None,
            price: offer.price,
            variant: None,
        }
    }

    fn offer<'b>(
        &'b self,
        value: &'b Value,
        page: &Page<'_>,
        inherited: Option<&str>,
        depth: usize,
    ) -> Option<Offer<'b>> {
        let items = entries(value);
        if depth > MAX_DEPTH || items.len() > MAX_NODES {
            return None;
        }
        let offers = items.iter().map(|offer| {
            if depth == 0 {
                self.resolve(offer)
            } else {
                offer
            }
        });
        let read = |offer: &'b Value, selected: bool| {
            let code = offer
                .get("priceCurrency")
                .and_then(Value::as_str)
                .and_then(normalize_currency);
            let currency = code.as_deref().or(inherited);
            let mut result = if page.selection.is_some()
                && let Some(nested) = offer.get("offers")
            {
                self.offer(nested, page, currency, depth + 1)
                    .unwrap_or_default()
            } else if let Some(price) = offer_amount(offer, currency, page.selection.is_some()) {
                Offer {
                    price: Some(price),
                    ..Offer::default()
                }
            } else {
                ["priceSpecification", "offers"]
                    .iter()
                    .filter_map(|key| offer.get(*key))
                    .find_map(|child| self.offer(child, page, currency, depth + 1))
                    .unwrap_or_default()
            };
            if selected {
                result.selected_image = offer.get("image").or(result.selected_image);
            }
            (result.price.is_some() || result.selected_image.is_some()).then_some(result)
        };
        // A single unqualified offer may describe the product itself. Never
        // choose an arbitrary sibling when the user selected a variant.
        if page.selection.is_some() {
            let mut matching = offers
                .clone()
                .filter(|offer| page.identity(offer) == Identity::Selected);
            if let Some(selected) = matching.next() {
                if matching.next().is_some() {
                    return None;
                }
                return read(selected, true);
            }
            if items.len() != 1 {
                return None;
            }
        } else if items.len() > 1 {
            // Other sellers or suggested products may precede the offer for
            // this page. Prefer its own declaration over an unqualified one.
            for rank in [Identity::Page, Identity::Unknown] {
                let mut matching = offers
                    .clone()
                    .filter(|offer| page.identity(offer) == rank)
                    .filter_map(|offer| read(offer, false));
                if let Some(first) = matching.next() {
                    // Plain seller lists use the first offer. Different
                    // unselected variant URLs need an agreed price.
                    if rank == Identity::Page
                        || !offers.clone().any(|offer| offer.get("url").is_some())
                    {
                        return Some(first);
                    }
                    return matching
                        .all(|next| next.price == first.price)
                        .then_some(first);
                }
            }
            return None;
        }
        offers
            .filter(|offer| page.identity(offer) != Identity::Other)
            .find_map(|offer| read(offer, false))
    }
}

#[derive(Default)]
struct Offer<'a> {
    price: Option<Price>,
    selected_image: Option<&'a Value>,
}

fn entries(value: &Value) -> &[Value] {
    value
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(std::slice::from_ref(value))
}

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
pub(super) enum Identity {
    Other,
    Unknown,
    Page,
    Selected,
}

#[derive(PartialEq, Eq)]
enum Selection {
    Variant(String),
    Sku(String),
    Options(Vec<(String, String)>),
    Ambiguous,
}

impl Selection {
    fn parse(url: &Url) -> Option<Self> {
        let mut selectors = url
            .query_pairs()
            .filter(|(key, _)| matches!(key.as_ref(), "variant" | "sku"));
        let Some((key, id)) = selectors.next() else {
            return Self::options(url);
        };
        // A conflicting selector is different from no preference. In particular,
        // it must not fall through to the first price in an array of offers.
        Some(
            if selectors.next().is_some() || id.is_empty() || id.len() > 80 {
                Self::Ambiguous
            } else if key == "sku" {
                Self::Sku(id.into_owned())
            } else {
                Self::Variant(id.into_owned())
            },
        )
    }

    fn options(url: &Url) -> Option<Self> {
        // Match page-declared option URLs even when the shop uses
        // separate style, color or size fields. Ignore tracking keys.
        let mut options = Vec::new();
        for (key, value) in url.query_pairs() {
            let key = key.to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "id" | "pid"
                    | "productid"
                    | "product_id"
                    | "pelement"
                    | "color"
                    | "colour"
                    | "size"
                    | "style"
            ) {
                if value.is_empty()
                    || value.len() > 80
                    || options.len() == 8
                    || options.iter().any(|(k, _)| k == &key)
                {
                    return Some(Self::Ambiguous);
                }
                options.push((key, value.into_owned()));
            }
        }
        options.sort_unstable();
        (!options.is_empty()).then_some(Self::Options(options))
    }
}

fn matches_id(value: &Value, id: &str) -> bool {
    value.as_str() == Some(id)
        || value
            .as_u64()
            .is_some_and(|number| number.to_string() == id)
}

struct Page<'a> {
    url: &'a Url,
    canonical: Option<Url>,
    selection: Option<Selection>,
}

pub(super) fn url_identity(raw: &str, page: &Url) -> Identity {
    Page::new(page, None).compare(raw, false)
}

/// Storefront aliases are metadata hints only. Never fetch these URLs.
fn same_store(page: &Url, url: &Url) -> bool {
    fn host(url: &Url) -> Option<&str> {
        let host = url.host_str()?;
        Some(
            host.strip_prefix("www.")
                .or_else(|| host.strip_prefix("m."))
                .unwrap_or(host),
        )
    }
    page.scheme() == url.scheme()
        && page.port() == url.port()
        && url.username().is_empty()
        && url.password().is_none()
        && host(page) == host(url)
}

fn graph_identifier(page: &Url, id: &Url) -> bool {
    if id.fragment().is_none() || !same_store(page, id) {
        return false;
    }
    // Graph fragments on the site's root identify nodes, not product pages.
    if id.path() == "/" {
        return true;
    }
    // Origins also uses /product/PROD{id}#product for its localized URLs.
    let Some(number) = id.path().strip_prefix("/product/PROD") else {
        return false;
    };
    origins::is_store(page)
        && origins::is_store(id)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && page
            .path()
            .split_once("/product/")
            .and_then(|(_, tail)| tail.split('/').nth(1))
            == Some(number)
}

impl<'a> Page<'a> {
    fn new(url: &'a Url, document: Option<&Html>) -> Self {
        let canonical = document.and_then(|doc| {
            let href = doc.select(CANONICAL.as_ref()?).next()?.attr("href")?;
            if href.len() > MAX_URL_LEN {
                return None;
            }
            let canonical = url.join(href).ok()?;
            same_store(url, &canonical).then_some(canonical)
        });
        Self {
            url,
            canonical,
            selection: Selection::parse(url),
        }
    }

    /// A canonical alias or fragment inheriting the request query cannot
    /// independently establish which option the store selected.
    fn explicit_selection(&self, raw: &str) -> bool {
        if !raw.split('#').next().is_some_and(|s| s.contains('?'))
            || url_identity(raw, self.url) != Identity::Selected
        {
            return false;
        }
        // A SKU or variant ID takes precedence in the general page ranking.
        // These fallback photos must also match any secondary options.
        let options = Selection::options(self.url);
        options != Some(Selection::Ambiguous)
            && self
                .url
                .join(raw)
                .is_ok_and(|url| Selection::options(&url) == options)
    }

    fn compare(&self, raw: &str, graph_id: bool) -> Identity {
        if raw.is_empty() || raw.len() > MAX_URL_LEN {
            return Identity::Other;
        }
        let Ok(url) = self.url.join(raw) else {
            return Identity::Other;
        };
        let matches = |page: &Url| {
            same_store(page, &url)
                && url.path().trim_end_matches('/') == page.path().trim_end_matches('/')
        };
        let alias = !matches(self.url);
        if alias && !self.canonical.as_ref().is_some_and(matches) {
            if graph_id && graph_identifier(self.url, &url) {
                return Identity::Unknown;
            }
            return Identity::Other;
        }
        match (&self.selection, Selection::parse(&url)) {
            (_, Some(Selection::Ambiguous)) | (Some(Selection::Ambiguous), Some(_)) => {
                Identity::Other
            }
            (None, Some(_)) => Identity::Unknown,
            // E.g. the store declares /bags/123-black as the canonical
            // product path for /bags/123?color=black.
            (Some(Selection::Options(_)), None) if alias => Identity::Selected,
            (Some(wanted), Some(actual)) if *wanted == actual => Identity::Selected,
            (Some(Selection::Options(wanted)), Some(Selection::Options(actual)))
                if wanted
                    .iter()
                    .any(|(k, v)| actual.iter().any(|(key, value)| k == key && v != value)) =>
            {
                Identity::Other
            }
            (Some(Selection::Variant(_)), Some(Selection::Variant(_)))
            | (Some(Selection::Sku(_)), Some(Selection::Sku(_))) => Identity::Other,
            _ => Identity::Page,
        }
    }

    fn identity(&self, item: &Value) -> Identity {
        let identity = if let Some(url) = item.get("url").and_then(Value::as_str) {
            self.compare(url, false)
        } else if let Some(id) = item.get("@id").and_then(Value::as_str)
            && (id.starts_with(['/', '?'])
                || id.starts_with("https://")
                || id.starts_with("http://"))
        {
            self.compare(id, true)
        } else {
            // A graph ID can also be an opaque identifier, e.g. a URN.
            Identity::Unknown
        };
        if identity != Identity::Other
            && let Some(Selection::Sku(id)) = &self.selection
            && item.get("hasVariant").is_none()
            && let Some(sku) = item.get("sku")
        {
            if matches_id(sku, id) {
                return Identity::Selected;
            }
            if !item.get("offers").is_some_and(|offers| {
                offers.is_array() || offers.get("sku").is_some_and(|sku| matches_id(sku, id))
            }) {
                return Identity::Other;
            }
        }
        identity
    }
}

fn offer_amount(offer: &Value, currency: Option<&str>, selected: bool) -> Option<Price> {
    let parse = |raw: &Value| match raw {
        // JSON numbers always use '.' as a decimal separator.
        Value::Number(n) => parse_price_to_cents_with_locale(&n.to_string(), false)
            .filter(|&c| c > 0)
            .map(|c| (c, currency.map(ToOwned::to_owned))),
        Value::String(s) => declared_price(s, currency),
        _ => None,
    };
    offer.get("price").and_then(parse).or_else(|| {
        // A range minimum is not evidence of a particular variant's price.
        let low = parse(offer.get("lowPrice")?)?;
        (!selected || parse(offer.get("highPrice")?)? == low).then_some(low)
    })
}

/// Some storefronts embed the current product for client-side rendering.
/// Only read the declared product, never search arbitrary app state or infer
/// a price scale from an integer. A handle or URL must identify this page.
fn catalog_product(value: &Value, page: &Page<'_>, base: &Url) -> Option<Product> {
    let embedded = value.pointer("/props/pageProps/product");
    let item = embedded.unwrap_or(value);
    if let Some(selection) = &page.selection {
        // A selected Next.js product must declare its own matching URL. A
        // handle, canonical alias or fragment inheriting the query isn't enough.
        let url = embedded?.get("url")?.as_str()?;
        if !page.explicit_selection(url) {
            return None;
        }
        if let Selection::Sku(id) = selection
            && item.get("sku").is_some_and(|sku| !matches_id(sku, id))
        {
            return None;
        }
    } else if let Some(url) = item.get("url").and_then(Value::as_str) {
        if page.compare(url, false) != Identity::Page {
            return None;
        }
    } else if !matching_handle(item, page.url) {
        return None;
    }
    let mut product = Graph::default().read(item, page, base);
    product.name = Some(product.name.or_else(|| text(item, "title"))?);
    product.image = product.image.or_else(|| {
        ["featured_image", "images"]
            .iter()
            .find_map(|key| images::from_json(item.get(*key)?, base))
    });
    Some(product)
}

fn matching_handle(item: &Value, page: &Url) -> bool {
    item.get("handle")
        .and_then(Value::as_str)
        .is_some_and(|handle| {
            !handle.is_empty()
                && page.path().trim_end_matches('/').rsplit('/').next() == Some(handle)
        })
}

/// Shopify themes mark the current catalog entry with a product handle.
/// Bind it to the final path and exactly one selected ID, ignoring analytics
/// scripts and unrelated items. Keep the listed price's currency and scale.
fn catalog_variant(
    item: &Value,
    page: &Url,
    selection: &Selection,
    base: &Url,
    social_price: Option<&Price>,
) -> Option<Product> {
    let variants = item.get("variants")?.as_array()?;
    if !matching_handle(item, page) || variants.len() > MAX_NODES {
        return None;
    }
    let (key, id) = match selection {
        Selection::Variant(id) if id.bytes().all(|b| b.is_ascii_digit()) => ("id", id),
        Selection::Sku(id) => ("sku", id),
        _ => return None,
    };
    let mut selected = variants
        .iter()
        .filter(|v| v.get(key).is_some_and(|value| matches_id(value, id)));
    let variant = selected.next()?;
    if selected.next().is_some() {
        return None;
    }
    let photo = variant
        .get("featured_image")
        .and_then(|image| images::from_json(image, base))
        .or_else(|| images::from_json(variant.pointer("/featured_media/preview_image")?, base));
    let price = social_price.and_then(|(listed, currency)| {
        let cents = variant.get("price")?.as_u64()?;
        let same_scale = item.get("price")?.as_u64()? == *listed || cents == *listed;
        (same_scale && (1..=MAX_PRICE_CENTS).contains(&cents)).then(|| (cents, currency.clone()))
    });
    Some(Product {
        name: text(item, "title"),
        description: item
            .get("description")
            .and_then(Value::as_str)
            .and_then(json_ld_description),
        image: photo,
        fallback_image: None,
        price,
        variant: text(variant, "public_title")
            .or_else(|| text(variant, "title"))
            .filter(|title| title != "Default Title"),
    })
}

#[cfg(test)]
mod tests {
    use super::super::generic::extract_generic_metadata;
    use super::*;
    use crate::domain::entities::ExtractedPresentMetadata;

    fn extract_page(path: &str, html: &str) -> ExtractedPresentMetadata {
        let url = Url::parse(&format!("https://store.example{path}")).unwrap();
        extract_generic_metadata(&Html::parse_document(html), &url)
    }

    #[test]
    fn primary_page_photo_requires_the_matching_page_product_and_selection() {
        let html = r##"<script type="application/ld+json">{"@graph":[
            {"@type":"WebPage","url":"/tea","mainEntity":{"@id":"#pot"},
             "primaryImageOfPage":{"@id":"#photo"}},
            {"@type":"Product","@id":"#pot","name":"Teapot"},
            {"@type":"ImageObject","@id":"#photo","contentUrl":"/pot.jpg?w=900&amp;v=1"}
        ]}</script>"##;
        let photo = Some("https://store.example/pot.jpg?w=900&v=1");
        assert_eq!(extract_page("/tea", html).image_url.as_deref(), photo);
        for unrelated in [
            html.replace("/tea", "/coffee"),
            html.replacen("#pot", "#other", 1),
            html.replace("ImageObject", "Organization"),
            html.replacen("#photo", "https://store.example/graph-id", 1),
            html.replace(
                r##"{"@id":"#photo"}"##,
                r#"[{"@type":"Organization","url":"/brand"}]"#,
            ),
            html.replace("/pot.jpg", "https://127.0.0.1/pot.jpg"),
            html.replace("/pot.jpg", "/placeholder.jpg"),
        ] {
            assert!(extract_page("/tea", &unrelated).image_url.is_none());
        }
        let selected = "/tea?sku=red";
        assert!(extract_page(selected, html).image_url.is_none());
        assert!(
            extract_page(selected, &html.replace("/tea", "#page"))
                .image_url
                .is_none()
        );
        let alias = format!(r#"<link rel="canonical" href="/tea">{html}"#);
        assert!(
            extract_page("/teapot?color=red", &alias)
                .image_url
                .is_none()
        );
        let exact = html.replace("/tea", selected);
        assert_eq!(extract_page(selected, &exact).image_url.as_deref(), photo);
        let social = format!(r#"{html}<meta property="og:image" content="/better.jpg">"#);
        assert_eq!(
            extract_page("/tea", &social).image_url.as_deref(),
            Some("https://store.example/better.jpg")
        );
    }

    #[test]
    fn asics_size_group_never_hides_the_page_photo_or_description() {
        let url = Url::parse(
            "https://www.asics.com/es/en-es/asics-core-jacket/p/2012D180-001.html?size=M",
        )
        .unwrap();
        let html = include_str!("../../../../tests/fixtures/asics_core_jacket.html");
        let (head, scripts) = html.split_once("<script").unwrap();
        let (product, group) = scripts.split_once("</script>").unwrap();
        let (group, tail) = group.split_once("</script>").unwrap();
        let expected = extract_generic_metadata(&Html::parse_document(html), &url);
        for source in [
            format!("{head}{group}</script><script{product}</script>{tail}"),
            html.replace(
                r#""ProductGroup","#,
                r##""ProductGroup","@id":"?size=M#group","##,
            ),
        ] {
            let item = extract_generic_metadata(&Html::parse_document(&source), &url);
            assert_eq!(item.image_url, expected.image_url);
            assert_eq!(item.description, expected.description);
            assert_eq!(item.price_cents, expected.price_cents);
        }
    }

    #[test]
    fn store_aliases_and_graph_ids_do_not_authorize_another_product() {
        let url = Url::parse("https://m.origins.eu/es/en/product/15360/10484/bath-body/sensory/ginger-essence/sensuous-skin-scent#/sku/22426").unwrap();
        let page = Page::new(&url, None);
        let desktop = url.as_str().replace("m.origins", "www.origins");
        assert!(page.compare(&desktop, false) == Identity::Page);
        assert!(page.compare(&desktop.replace("10484", "10485"), false) == Identity::Other);
        assert!(
            page.compare("https://www.origins.eu/product/PROD10484#product", true)
                == Identity::Unknown
        );
        assert!(
            page.compare("https://www.origins.eu/product/PROD10485#product", true)
                == Identity::Other
        );
        let html = r##"<script type="application/ld+json">
            {"@type":"Product","@id":"https://store.example/#/schema/Product/123",
             "name":"Teapot","image":"/teapot.jpg"}
        </script>"##;
        let item = extract_page("/tea", html);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/teapot.jpg")
        );
        assert_eq!(
            extract_page("/tea", &html.replace("@id", "url")).image_url,
            None
        );
    }

    #[test]
    fn a_richer_duplicate_can_replace_the_entire_record_but_never_fill_gaps() {
        let html = r#"<script type="application/ld+json">[
            {"@type":"Product","url":"/tea","name":"Teapot","description":"Old copy"},
            {"@type":"Product","url":"/tea","name":"Teapot","image":"/new.jpg","offers":{"price":35}}
        ]</script>"#;
        let item = extract_page("/tea", html);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/new.jpg")
        );
        assert_eq!(item.price_cents, Some(3500));
        assert_eq!(item.description, None);
        for changed in [
            html.replacen("Teapot", "Mug", 1),
            html.replacen(r#""url":"/tea""#, r#""url":"/tea","sku":"old""#, 1),
        ] {
            let item = extract_page("/tea", &changed);
            assert!(item.image_url.is_none() && item.price_cents.is_none());
            assert_eq!(item.description.as_deref(), Some("Old copy"));
        }
    }

    #[test]
    fn explicitly_selected_product_precedes_a_generic_main_entity() {
        let html = r#"<script type="application/ld+json">{"@graph":[
          {"@type":"Product","url":"?variant=red","name":"Red","image":"/red.jpg"},
          {"@type":"WebPage","mainEntity":{"@type":"Product","url":"/tea","name":"Teapot"}}
        ]}</script>"#;
        assert_eq!(extract_page("/tea", html).name.as_deref(), Some("Teapot"));
        let selected = extract_page("/tea?variant=red", html);
        assert_eq!(selected.name.as_deref(), Some("Red"));
        assert_eq!(
            selected.image_url.as_deref(),
            Some("https://store.example/red.jpg")
        );
    }

    #[test]
    fn page_offer_precedes_unqualified_and_unrelated_offers() {
        let html = r#"<script type="application/ld+json">
          {"@type":"Product","name":"Teapot","offers":[
            {"url":"/other","price":1,"priceCurrency":"USD"},
            {"url":"?variant=red","price":2},
            {"price":3}, {"url":"/tea","price":35,"priceCurrency":"EUR"}
          ]}
        </script>"#;
        let item = extract_page("/tea", html);
        assert_eq!(item.price_cents, Some(3500));
        assert_eq!(item.currency.as_deref(), Some("EUR"));
    }

    #[test]
    fn primary_product_wins_over_recommendations_and_resolves_local_graph_references() {
        let html = r##"
            <script type="Application/LD+JSON; charset=utf-8">
              {"@graph":[
                {"@type":"Product","url":"/extras","name":"Other","description":"Wrong",
                  "image":"/wrong.jpg","offers":{"price":9,"priceCurrency":"USD"}},
                {"@type":"WebPage","mainEntity":{"@id":"#main"}},
                {"@id":"#main","@type":["Thing","https://schema.org/Product"],"name":"Coffee set",
                  "image":[{"@id":"#missing"},{"@id":"#photo"}],"offers":[{"@id":"#sale"}]},
                {"@id":"#photo","@type":"ImageObject","contentUrl":"//cdn.example/coffee.jpg"},
                {"@id":"#sale","@type":"Offer","priceCurrency":"EUR",
                 "priceSpecification":{"price":"24,95"}}
              ]}
            </script>
        "##;
        let item = extract_page("/coffee", html);
        assert_eq!(item.name.as_deref(), Some("Coffee set"));
        assert_eq!(item.description, None);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://cdn.example/coffee.jpg")
        );
        assert_eq!(item.price_cents, Some(2495));
        assert_eq!(item.currency.as_deref(), Some("EUR"));
    }

    #[test]
    fn product_group_only_uses_the_uniquely_matching_variant_and_its_offer() {
        let html = r#"<script type="application/ld+json">{
          "@type":"ProductGroup", "name":"Hiking boots","description":"Leather upper.",
          "hasVariant":[
            {"@type":"Product","url":"/boots?variant=1","image":"red.jpg","offers":{"price":24}},
            {"@type":"Product","url":"/boots?variant=2","image":"green.jpg","offers":[
              {"url":"?variant=1","price":24,"priceCurrency":"EUR"},
              {"url":"?variant=2","price":"£32.50"}
            ]}
          ]
        }</script>"#;
        let chosen = extract_page("/boots?variant=2&ref=share", html);
        assert_eq!(chosen.name.as_deref(), Some("Hiking boots"));
        assert_eq!(chosen.description.as_deref(), Some("Leather upper."));
        assert_eq!(
            chosen.image_url.as_deref(),
            Some("https://store.example/green.jpg")
        );
        assert_eq!(chosen.price_cents, Some(3250));
        assert_eq!(chosen.currency.as_deref(), Some("GBP"));
        for path in ["/boots", "/boots?variant=3", "/boots?variant=1&variant=2"] {
            let item = extract_page(path, html);
            assert!(item.image_url.is_none() && item.price_cents.is_none());
        }
    }

    #[test]
    fn selected_graph_variant_inherits_the_main_product_but_only_its_own_photo() {
        let html = r##"<script type="application/ld+json">
          {"@graph":[
            {"@type":"WebPage","mainEntity":{"@id":"#boots"}},
            {"@type":"ProductGroup","@id":"#boots","name":"Rain boots",
             "description":"Waterproof.","hasVariant":[{"@id":"#red"},{"@id":"#navy"}]},
            {"@type":"Product","@id":"#red","url":"?variant=red","image":"/red.jpg"},
            {"@type":"Product","@id":"#navy","url":"?variant=navy","image":"/navy.jpg"}
          ]}
        </script>"##;
        for page in [html.to_owned(), html.replace("mainEntity", "about")] {
            let item = extract_page("/boots?variant=navy", &page);
            assert_eq!(item.name.as_deref(), Some("Rain boots"));
            assert_eq!(item.description.as_deref(), Some("Waterproof."));
            assert_eq!(
                item.image_url.as_deref(),
                Some("https://store.example/navy.jpg")
            );
            let group = extract_page("/boots", &page);
            assert_eq!(group.name.as_deref(), Some("Rain boots"));
            assert!(group.image_url.is_none());
        }
    }

    #[test]
    fn only_a_declared_store_canonical_can_identify_a_different_product_path() {
        let html = r#"<meta property="og:title" content="Current product">
          <meta property="og:image" content="/current.jpg">
          <script type="application/ld+json">
            {"@type":"ProductGroup","url":"/bags/123-black","name":"Black bag",
              "hasVariant":[{"@type":"Product","url":"/bags/123-black","image":"/black.jpg",
                "offers":{"price":19.99,"priceCurrency":"EUR"}}]}
          </script>"#;
        let path = "/bags/123?color=black";
        let item = extract_page(path, html);
        assert_eq!(item.name.as_deref(), Some("Current product"));
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/current.jpg")
        );
        assert!(item.price_cents.is_none());

        let linked = format!(r#"<link rel="canonical" href="/bags/123-black">{html}"#);
        let item = extract_page(path, &linked);
        assert_eq!(item.name.as_deref(), Some("Black bag"));
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/black.jpg")
        );
        assert_eq!(item.price_cents, Some(1999));
        let other_store = linked.replace("/bags/", "https://another.example/bags/");
        assert_eq!(extract_page(path, &other_store).price_cents, None);
    }

    #[test]
    fn multiple_sizes_on_one_style_page_can_only_supply_a_unanimous_price() {
        let html = r##"<link rel="canonical" href="/shirt">
          <script type="application/ld+json">
            {"@type":"ProductGroup","url":"/shirt","name":"Shirt","hasVariant":[
              {"@type":"Product","@id":"/shirt/blue#S","name":"Small","image":"/small.jpg",
               "offers":{"price":159.99,"priceCurrency":"EUR"}},
              {"@type":"Product","@id":"/shirt/blue#M","name":"Medium","image":"/medium.jpg",
               "offers":{"price":"159.99","priceCurrency":"EUR"}},
              {"url":"/shirt/red"}
            ]}
          </script>"##;
        let item = extract_page("/shirt/blue", html);
        assert_eq!(item.name.as_deref(), Some("Shirt"));
        assert_eq!(item.image_url, None);
        assert_eq!(item.price_cents, Some(15999));
        assert_eq!(item.currency.as_deref(), Some("EUR"));
        for changed in [
            html.replacen("EUR", "USD", 1),
            html.replacen("159.99", "99", 1),
        ] {
            assert_eq!(extract_page("/shirt/blue", &changed).price_cents, None);
        }
    }

    #[test]
    fn a_selected_sku_or_offer_can_supply_its_own_price_and_photo() {
        let html = r#"<script type="application/ld+json">
          {"@type":"Product","@id":"urn:product:tea","sku":"SET","name":"Tea set","image":"/default.jpg","offers":[
            {"url":"?variant=1","sku":"A","image":"/one.jpg","price":14},
            {"url":"?variant=2","sku":"B","image":"/two.jpg","price":25}
          ]}
        </script>"#;
        for path in ["/tea?sku=B", "/tea?variant=2"] {
            let item = extract_page(path, html);
            assert_eq!(item.price_cents, Some(2500));
            assert_eq!(
                item.image_url.as_deref(),
                Some("https://store.example/two.jpg")
            );
        }
        let nested = html.replace(r#""price":25"#, r#""offers":{"price":25}"#);
        let item = extract_page("/tea?variant=2", &nested);
        assert_eq!(item.price_cents, Some(2500));
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/two.jpg")
        );
        for path in [
            "/tea?sku=A&sku=B",
            "/tea?variant=2&sku=A",
            "/tea?variant=1&variant=2",
        ] {
            let item = extract_page(path, html);
            assert_eq!(item.price_cents, None);
            assert_eq!(
                item.image_url.as_deref(),
                Some("https://store.example/default.jpg")
            );
        }
        let item = extract_page("/tea?variant=2", &html.replace("?variant=", "?ref="));
        assert_eq!(item.price_cents, None);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/default.jpg")
        );
    }

    #[test]
    fn variant_photo_falls_back_to_one_matching_offer() {
        let html = r#"<script type="application/ld+json">
          {"@type":"ProductGroup","name":"Pen","hasVariant":[
            {"@type":"Product","sku":"R","offers":{"image":"/red.jpg"}},
            {"@type":"Product","sku":"B","offers":{"image":"/blue.jpg"}}
          ]}
        </script>"#;
        let item = extract_page("/pen?sku=B", html);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/blue.jpg")
        );
        let other = html.replace(
            r#""image":"/blue.jpg""#,
            r#""url":"/other","image":"/blue.jpg""#,
        );
        assert_eq!(extract_page("/pen?sku=B", &other).image_url, None);
        assert_eq!(extract_page("/pen", html).image_url, None);
    }

    #[test]
    fn variant_prices_ignore_sibling_currencies_and_unmatched_aggregate_offers() {
        let html = r#"<script type="application/ld+json">
          {"@type":"Product","name":"Pen","offers":{"@type":"AggregateOffer",
            "priceCurrency":"EUR", "lowPrice":"1.00", "offers":[
              {"url":"?variant=1","price":"1.00"},
              {"url":"?variant=2","price":"5.25"}
            ]}}
        </script>"#;
        let selected = extract_page("/pen?variant=2", html);
        assert_eq!(selected.price_cents, Some(525));
        assert_eq!(selected.currency.as_deref(), Some("EUR"));
        for item in [
            extract_page("/pen?variant=3", html),
            extract_page("/pen?variant=1", &html.replace("variant=2", "variant=1")),
        ] {
            assert!(item.price_cents.is_none() && item.currency.is_none());
        }

        let incomplete = r#"<script type="application/ld+json">
          {"@type":"Product","name":"Pen","offers":[{"priceCurrency":"USD"},{"price":"10.00"}]}
        </script>"#;
        let item = extract_page("/pen", incomplete);
        assert_eq!(item.price_cents, Some(1000));
        assert!(item.currency.is_none());

        let range = r#"<script type="application/ld+json">
          {"@type":"ProductGroup","name":"Pen","offers":{"@type":"AggregateOffer",
            "priceCurrency":"EUR","lowPrice":"1.00","highPrice":"5.25"}}
        </script>"#;
        assert_eq!(extract_page("/pen?variant=2", range).price_cents, None);
        let fixed = range.replace("5.25", "1.00");
        assert_eq!(
            extract_page("/pen?variant=2", &fixed).price_cents,
            Some(100)
        );
    }

    #[test]
    fn selected_catalog_variant_supplies_its_own_image_title_and_confirmed_price_scale() {
        let html = r#"
          <meta property="og:title" content="Cotton coat">
          <meta property="og:image" content="/default.jpg">
          <meta property="og:price:amount" content="68.95">
          <meta property="og:price:currency" content="USD">
          <script type="application/json" id="ProductJson-product-template">
            {"handle":"cotton-coat","title":"Cotton coat","description":"<p>Quilted.</p>",
             "price":6895,"variants":[
              {"id":41,"public_title":"Blue / S","price":6895,"featured_image":{"src":"/blue.jpg"}},
              {"id":42,"public_title":"Gray / M","price":7499,
               "featured_image":{"src":"//cdn.example/gray.jpg?v=2"}}
             ]}
          </script>"#;
        let path = "/products/cotton-coat?variant=42&ref=share";
        let chosen = extract_page(path, html);
        assert_eq!(chosen.name.as_deref(), Some("Cotton coat"));
        assert_eq!(chosen.description.as_deref(), Some("Gray / M — Quilted."));
        assert_eq!(
            chosen.image_url.as_deref(),
            Some("https://cdn.example/gray.jpg?v=2")
        );
        assert_eq!(chosen.price_cents, Some(7499));
        assert_eq!(chosen.currency.as_deref(), Some("USD"));
        let with_sku = html.replace(r#""id":42"#, r#""id":42,"sku":"gray-m""#);
        let by_sku = extract_page("/products/cotton-coat?sku=gray-m", &with_sku);
        assert_eq!(by_sku.image_url, chosen.image_url);
        assert_eq!(by_sku.price_cents, chosen.price_cents);
        for item in [
            extract_page("/products/another?variant=42", html),
            extract_page("/products/cotton-coat?variant=41&variant=42", html),
            extract_page(path, &html.replace("41", "42")),
        ] {
            assert_eq!(
                item.image_url.as_deref(),
                Some("https://store.example/default.jpg")
            );
            assert_eq!(item.price_cents, Some(6895));
            assert_eq!(item.description, None);
        }
        let unverified = extract_page(path, &html.replace("6895", "68"));
        assert_eq!(unverified.price_cents, Some(6895));
    }

    #[test]
    fn option_queries_match_independently_of_order_and_tracking() {
        let html = r#"<script type="application/ld+json">
          {"@type":"Product","name":"Travel mug","offers":[
             {"url":"?color=blue&size=M","price":16,"image":"/blue.jpg"},
             {"url":"?color=red&size=M","price":18,"image":"/red.jpg"}]}
        </script>"#;
        let item = extract_page("/mug?size=M&utm_source=share&color=red", html);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/red.jpg")
        );
        assert_eq!(item.price_cents, Some(1800));
        for path in ["/mug", "/mug?size=M", "/mug?color=blue&color=red&size=M"] {
            let item = extract_page(path, html);
            assert_eq!(item.image_url, None);
            assert_eq!(item.price_cents, None);
        }
    }

    #[test]
    fn embedded_catalogs_require_a_page_identity_and_never_guess_price_units() {
        for html in [
            r#"<script type="application/json" id="ProductJson-main">
                {"title":"Linen wrap","handle":"linen-wrap","price":2999,
                "featured_image":{"src":"/linen.png"}}
            </script>"#,
            r#"<script type="application/json" id="__NEXT_DATA__">
              {"props":{"pageProps":{
                "related":[{"name":"Another","image":"/wrong.png"}],
                "product":{"name":"Linen wrap","url":"/products/linen-wrap",
                "images":["/placeholder.png",{"url":"/linen.png"}],"price":29.99}
              }}}
            </script>"#,
        ] {
            let found = extract_page("/products/linen-wrap", html);
            assert_eq!(found.name.as_deref(), Some("Linen wrap"));
            assert_eq!(
                found.image_url.as_deref(),
                Some("https://store.example/linen.png")
            );
            assert_eq!(found.price_cents, None);
            assert_eq!(extract_page("/products/other-item", html).image_url, None);
        }
    }

    #[test]
    fn selected_next_product_requires_an_explicit_matching_url() {
        let html = r#"<script type="application/json" id="__NEXT_DATA__">
            {"props":{"pageProps":{"product":{"name":"Red teapot","handle":"teapot",
              "url":"/products/teapot?sku=red","sku":"red","price":2999,
              "images":[{"src":"https://cdn.example/red.jpg"}]}}}}
        </script>"#;
        let path = "/products/teapot?sku=red&utm_source=share";
        for item in [
            extract_page(path, html),
            extract_page(
                "/products/teapot?sku=red&size=M",
                &html.replace("sku=red", "size=M&sku=red"),
            ),
            extract_page(
                "/products/teapot?size=M&color=red",
                &html.replace("sku=red", "color=red&size=M"),
            ),
        ] {
            assert_eq!(item.name.as_deref(), Some("Red teapot"));
            assert_eq!(
                item.image_url.as_deref(),
                Some("https://cdn.example/red.jpg")
            );
            assert_eq!(item.price_cents, None);
        }
        for item in [
            extract_page("/products/teapot?sku=blue", html),
            extract_page(
                "/products/teapot?sku=red&color=red",
                &html.replace("sku=red", "sku=red&color=blue"),
            ),
            extract_page("/products/teapot?sku=red&size=M", html),
            extract_page(
                "/products/teapot?sku=red&size=M&size=M",
                &html.replace("sku=red", "sku=red&size=M&size=M"),
            ),
            extract_page("/products/teapot?sku=red&sku=red", html),
            extract_page("/products/other?sku=red", html),
            extract_page(path, &html.replace("?sku=red", "")),
            extract_page(path, &html.replace(r#""url":"#, r#""unused":"#)),
            extract_page(path, &html.replace(r#""sku":"red""#, r#""sku":"blue""#)),
            extract_page(path, &html.replace("/products/teapot?sku=red", "#product")),
        ] {
            assert_eq!(item.image_url, None);
            assert_ne!(item.name.as_deref(), Some("Red teapot"));
        }
    }

    #[test]
    fn selected_next_product_only_supplies_a_missing_structured_photo() {
        let html = r#"<script type="application/ld+json">
            {"@type":"Product","url":"?variant=42","name":"Travel mug","image":"/main.jpg"}
          </script>
          <script type="application/json" id="__NEXT_DATA__">
            {"props":{"pageProps":{"product":{
              "name":"Mug","url":"?variant=42","image":"/backup.jpg"
            }}}}
          </script>"#;
        let path = "/mug?variant=42";
        let item = extract_page(path, html);
        assert_eq!(
            item.image_url.as_deref(),
            Some("https://store.example/main.jpg")
        );
        let missing = extract_page(path, &html.replace("/main.jpg", "/placeholder.png"));
        assert_eq!(missing.name.as_deref(), Some("Travel mug"));
        assert_eq!(
            missing.image_url.as_deref(),
            Some("https://store.example/backup.jpg")
        );
    }

    #[test]
    fn aggregate_budget_allows_large_product_data_but_skips_oversized_scripts() {
        let html = |size| {
            format!(
                r#"
            <script type="application/ld+json">{{"@type":"Product","name":"Full","padding":"{}"}}</script>
            <meta property="og:title" content="Fallback">
            "#,
                "x".repeat(size)
            )
        };
        assert_eq!(
            extract_page("/p", &html(80 * 1024)).name.as_deref(),
            Some("Full")
        );
        assert_eq!(
            extract_page("/p", &html(MAX_JSON_BYTES)).name.as_deref(),
            Some("Fallback")
        );
    }
}
