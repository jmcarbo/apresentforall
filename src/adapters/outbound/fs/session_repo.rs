use std::path::PathBuf;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::adapters::outbound::fs::storage::{
    atomic_write_json, delete_file, ensure_dir, entity_file_path, read_json,
};
use crate::application::ports::SessionRepository;
use crate::domain::entities::Session;
use crate::domain::errors::DomainError;
use crate::domain::ids::SessionId;

pub struct FileSessionRepository {
    dir: PathBuf,
    lock: RwLock<()>,
}

impl FileSessionRepository {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let dir = data_dir.into().join("sessions");
        ensure_dir(&dir)?;
        Ok(Self {
            dir,
            lock: RwLock::new(()),
        })
    }
}

#[async_trait]
impl SessionRepository for FileSessionRepository {
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, DomainError> {
        if !id.is_valid() {
            return Ok(None);
        }
        let _guard = self.lock.read().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || read_json::<Session>(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn save(&self, session: &Session) -> Result<(), DomainError> {
        if !session.id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid session id".to_owned(),
            ));
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, session.id.as_str())?;
        let cloned = session.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path, &cloned))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &SessionId) -> Result<(), DomainError> {
        if !id.is_valid() {
            return Ok(());
        }
        let _guard = self.lock.write().await;
        let path = entity_file_path(&self.dir, id.as_str())?;
        tokio::task::spawn_blocking(move || delete_file(&path))
            .await
            .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
