use std::sync::Arc;

use crate::application::ports::UrlMetadataFetcher;
use crate::domain::entities::ExtractedPresentMetadata;
use crate::domain::errors::DomainError;
use crate::domain::rules::validate_http_url;

pub struct MetadataService {
    fetcher: Arc<dyn UrlMetadataFetcher>,
}

impl MetadataService {
    pub fn new(fetcher: Arc<dyn UrlMetadataFetcher>) -> Self {
        Self { fetcher }
    }

    pub async fn extract_from_url(
        &self,
        raw_url: &str,
    ) -> Result<ExtractedPresentMetadata, DomainError> {
        let parsed = validate_http_url(raw_url, "url")?;
        self.fetcher.fetch_metadata(&parsed).await
    }
}
