pub mod amazon;
mod asics;
mod catalog;
mod catalog_policy;
pub mod generic;
pub mod http_scraper;
mod image_policy;
mod images;
mod links;
mod origins;
pub mod ssrf;
mod structured;

fn product_from_link(url: &url::Url) -> Option<crate::domain::entities::ExtractedPresentMetadata> {
    origins::product_from_link(url)
        .or_else(|| asics::ProductLink::parse(url).map(|link| link.draft()))
        .or_else(|| links::draft(url))
}
