pub mod amazon;
mod asics;
pub mod generic;
pub mod http_scraper;
mod origins;
pub mod ssrf;

fn product_from_link(url: &url::Url) -> Option<crate::domain::entities::ExtractedPresentMetadata> {
    origins::product_from_link(url)
        .or_else(|| asics::ProductLink::parse(url).map(|link| link.draft()))
}
