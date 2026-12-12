use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use super::storage::{
    atomic_write_json_with_cipher, delete_file, directory_exists, ensure_dir, entity_file_path,
    read_json_with_cipher, sync_directory,
};
use crate::application::ports::{MailOutboxRepository, StorageCipher};
use crate::domain::entities::{
    MAX_MAIL_BATCHES, MAX_PENDING_MAIL_EVENTS, MailBatch, RecipientTarget,
};
use crate::domain::errors::DomainError;
use crate::domain::ids::MailActivityId;
use crate::domain::pqc::KeyScope;

/// One atomic record per delivery. The filename is also its stable activity ID.
pub struct FileMailOutboxRepository {
    data_dir: PathBuf,
    dir: PathBuf,
    cipher: Arc<dyn StorageCipher>,
    writes: Arc<Mutex<()>>,
}

impl FileMailOutboxRepository {
    pub fn with_cipher(
        data_dir: impl Into<PathBuf>,
        cipher: Arc<dyn StorageCipher>,
    ) -> Result<Self, DomainError> {
        let data_dir = data_dir.into();
        let dir = data_dir.join("mail_outbox");
        ensure_dir(&dir)?;
        sync_directory(&data_dir)?;
        Ok(Self {
            data_dir,
            dir,
            cipher,
            writes: Arc::default(),
        })
    }

    fn path(&self, id: &MailActivityId) -> Result<PathBuf, DomainError> {
        if !id.is_valid() {
            return Err(DomainError::ValidationError(
                "invalid mail batch ID".to_owned(),
            ));
        }
        entity_file_path(&self.dir, id.as_str())
    }

    // Validate string lengths before retaining a parsed batch. Counts alone
    // cannot bound memory if a corrupt record contains multi-megabyte IDs.
    fn validate_ids(batch: &MailBatch) -> Result<(), DomainError> {
        let valid = batch.recipient.is_valid()
            && batch.group.is_valid()
            && batch.events.iter().all(|event| {
                event.actor.is_valid()
                    && event.wish.as_ref().is_none_or(|(id, target)| {
                        id.is_valid()
                            && match target {
                                RecipientTarget::AccountUser(user) => user.is_valid(),
                                RecipientTarget::ManagedPerson(person) => person.is_valid(),
                                RecipientTarget::Subgroup(subgroup) => subgroup.is_valid(),
                            }
                    })
            });
        if !valid {
            return Err(DomainError::StorageError(
                "invalid mail outbox identifiers".to_owned(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl MailOutboxRepository for FileMailOutboxRepository {
    fn load(&self) -> Result<Vec<MailBatch>, DomainError> {
        if !directory_exists(&self.dir)? {
            return Ok(Vec::new());
        }
        let scan_error = |e| DomainError::StorageError(format!("failed to read mail outbox: {e}"));
        let mut batches = Vec::new();
        let mut events = 0;
        for entry in fs::read_dir(&self.dir).map_err(scan_error)? {
            let path = entry.map_err(scan_error)?.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let Some(batch) = read_json_with_cipher::<MailBatch>(
                &self.data_dir,
                &path,
                self.cipher.as_ref(),
                &KeyScope::Instance,
            )?
            else {
                continue;
            };
            // Even in plaintext mode, a renamed batch must never cause us to
            // overwrite or retire a different delivery on the next save/delete.
            if self.path(&batch.id)? != path {
                return Err(DomainError::StorageError(
                    "mail outbox ID mismatch".to_owned(),
                ));
            }
            Self::validate_ids(&batch)?;
            events += batch.events.len();
            if batches.len() >= MAX_MAIL_BATCHES || events > MAX_PENDING_MAIL_EVENTS {
                return Err(DomainError::StorageError(
                    "mail outbox exceeds pending delivery limits".to_owned(),
                ));
            }
            batches.push(batch);
        }
        Ok(batches)
    }

    async fn save(&self, batch: &MailBatch) -> Result<(), DomainError> {
        let path = self.path(&batch.id)?;
        Self::validate_ids(batch)?;
        let data_dir = self.data_dir.clone();
        let cipher = self.cipher.clone();
        // A cancelled async caller cannot release the lock while the blocking
        // rename is still in flight and resurrect a batch after deletion.
        let guard = self.writes.clone().lock_owned().await;
        let batch = batch.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let scope = KeyScope::Instance;
            if let Err(err) =
                atomic_write_json_with_cipher(&data_dir, &path, &batch, cipher.as_ref(), &scope)
            {
                // A failed directory sync can follow a successful rename. If the
                // exact batch is visible, retry the sync rather than sending an
                // individual fallback that would duplicate the recovered event.
                let visible =
                    read_json_with_cipher::<MailBatch>(&data_dir, &path, cipher.as_ref(), &scope)?;
                if visible.as_ref() != Some(&batch) {
                    return Err(err);
                }
                sync_directory(path.parent().expect("outbox file has a parent"))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }

    async fn delete(&self, id: &MailActivityId) -> Result<(), DomainError> {
        let path = self.path(id)?;
        let dir = self.dir.clone();
        let guard = self.writes.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            if !directory_exists(&dir)? {
                return Ok(());
            }
            delete_file(&path)?;
            sync_directory(&dir)
        })
        .await
        .map_err(|e| DomainError::StorageError(format!("task join error: {e}")))?
    }
}
