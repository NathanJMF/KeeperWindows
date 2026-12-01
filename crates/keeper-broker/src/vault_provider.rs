//! Async vault access abstraction bridging [`keeper_vault::VaultWorkerClient`] and deterministic
//! in-process [`keeper_vault::KdbxVault`] providers for tests and embedded execution.

use async_trait::async_trait;
use keeper_vault::{
    EditCommitOutcome, KdbxVault, OwnerSnapshot, SecretPayload, SecretPurpose, SecretText,
    SshCredentials, VaultCatalog, VaultEditSpec, VaultError, VaultResult, VaultWorkerClient,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Non-secret metadata view of a vault entry returned to policy checks and `list_entries`.
#[derive(Debug, Clone)]
pub struct VaultEntryView {
    /// Entry UUID.
    pub id: Uuid,
    /// Entry title.
    pub title: String,
    /// Containing group UUID.
    pub group_id: Uuid,
    /// Path of ancestor group names inside the vault.
    pub group_path: Vec<String>,
    /// Entry username (may be empty).
    pub username: String,
    /// Entry URL (may be empty).
    pub url: String,
    /// Entry notes (may be empty).
    pub notes: String,
    /// Whether the entry defines a TOTP seed/URI.
    pub has_totp: bool,
    /// Names of custom string attributes defined on the entry.
    pub custom_attribute_keys: Vec<String>,
    /// Attachment filenames present on the entry.
    pub attachments: Vec<String>,
    /// Optional entry modification timestamp (Unix seconds).
    pub modified: Option<i64>,
    /// Vault-level fingerprint at the time this snapshot was read.
    pub vault_fingerprint: Option<String>,
}

/// Async secret & vault mutation provider consumed by [`crate::scoped`] and workflow/SSH/guest
/// coordinators.
#[async_trait]
pub trait VaultSecretProvider: Send + Sync {
    /// Fetches targeted secret material for `entry_id` inside `vault_id`.
    async fn get_secret(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        purpose: SecretPurpose,
    ) -> VaultResult<SecretPayload>;

    /// Reads an entry's metadata snapshot.
    async fn read_entry_view(&self, vault_id: Uuid, entry_id: Uuid) -> VaultResult<VaultEntryView>;

    /// Lists scoped metadata views for `entry_ids` inside `vault_id`.
    async fn list_entry_views(
        &self,
        vault_id: Uuid,
        entry_ids: &[Uuid],
    ) -> VaultResult<Vec<VaultEntryView>>;

    /// Reads the non-secret discovery catalog for `vault_id`.
    async fn catalog(&self, vault_id: Uuid) -> VaultResult<VaultCatalog>;

    /// Applies an approved agent edit (`request_id`) and commits durably when supported.
    async fn apply_edit(
        &self,
        vault_id: Uuid,
        request_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome>;

    /// Applies a direct owner edit (`is_agent = false`) and commits durably when supported.
    /// Permits owner-only operations such as root-level entry creation and permanent deletion.
    async fn apply_owner_edit(
        &self,
        vault_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        self.apply_edit(vault_id, Uuid::new_v4(), spec).await
    }

    /// Two-phase staged edit: stages KDBX temp file first, invokes `gate()` after staging
    /// succeeds (to rotate credential revisions and mark `edit_requests.status = 'dispatched'`),
    /// and commits atomically only if `gate()` returns `true`.
    async fn apply_edit_staged(
        &self,
        vault_id: Uuid,
        request_id: Uuid,
        spec: &VaultEditSpec,
        gate: &mut (dyn FnMut() -> bool + Send),
    ) -> VaultResult<EditCommitOutcome> {
        if !gate() {
            return Err(VaultError::Cancelled);
        }
        self.apply_edit(vault_id, request_id, spec).await
    }

    /// Reads the unlocked owner snapshot (`groups`, `entries`, `recycle_bin`).
    async fn owner_snapshot(&self, vault_id: Uuid) -> VaultResult<OwnerSnapshot>;

    /// Locks the specified vault and clears its in-memory keys/state.
    async fn lock_vault(&self, vault_id: Uuid) -> VaultResult<()>;
}

/// Production [`VaultSecretProvider`] routing requests to per-vault [`VaultWorkerClient`] processes.
#[derive(Default)]
pub struct VaultWorkerProvider {
    workers: RwLock<HashMap<Uuid, Arc<AsyncMutex<VaultWorkerClient>>>>,
}

impl VaultWorkerProvider {
    /// Creates an empty worker registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces an open [`VaultWorkerClient`] for `vault_id`.
    pub fn insert_worker(&self, vault_id: Uuid, client: VaultWorkerClient) {
        self.workers
            .write()
            .insert(vault_id, Arc::new(AsyncMutex::new(client)));
    }

    /// Removes and returns the [`VaultWorkerClient`] for `vault_id`, if registered.
    pub fn remove_worker(&self, vault_id: Uuid) -> Option<Arc<AsyncMutex<VaultWorkerClient>>> {
        self.workers.write().remove(&vault_id)
    }

    /// Returns whether `vault_id` has an active registered worker client.
    pub fn has_vault(&self, vault_id: Uuid) -> bool {
        self.workers.read().contains_key(&vault_id)
    }

    fn worker(&self, vault_id: Uuid) -> VaultResult<Arc<AsyncMutex<VaultWorkerClient>>> {
        self.workers
            .read()
            .get(&vault_id)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(format!("Vault {vault_id} is locked.")))
    }
}

fn view_from_snapshot_entry(
    summary: keeper_vault::EntrySnapshot,
    vault_fingerprint: Option<String>,
) -> VaultEntryView {
    VaultEntryView {
        id: summary.id,
        title: summary.title,
        group_id: summary.group_id,
        group_path: summary.group_path,
        username: summary.username,
        url: summary.url,
        notes: summary.notes,
        has_totp: summary.has_totp,
        custom_attribute_keys: summary.custom_attribute_keys,
        attachments: summary.attachments.into_iter().map(|a| a.name).collect(),
        modified: summary.modified,
        vault_fingerprint,
    }
}

#[async_trait]
impl VaultSecretProvider for VaultWorkerProvider {
    async fn get_secret(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        purpose: SecretPurpose,
    ) -> VaultResult<SecretPayload> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard.secret_for_action(entry_id, purpose).await
    }

    async fn read_entry_view(&self, vault_id: Uuid, entry_id: Uuid) -> VaultResult<VaultEntryView> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        let (_, _, fp) = guard.ping().await.unwrap_or((false, None, None));
        let snapshot = guard.snapshot().await?;
        let summary = snapshot
            .entries
            .into_iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| VaultError::NotFound(format!("Entry {entry_id} is unavailable.")))?;
        Ok(view_from_snapshot_entry(summary, fp))
    }

    async fn list_entry_views(
        &self,
        vault_id: Uuid,
        entry_ids: &[Uuid],
    ) -> VaultResult<Vec<VaultEntryView>> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        let (_, _, fp) = guard.ping().await.unwrap_or((false, None, None));
        let snapshot = guard.snapshot().await?;
        let wanted: HashSet<Uuid> = entry_ids.iter().copied().collect();
        Ok(snapshot
            .entries
            .into_iter()
            .filter(|summary| wanted.contains(&summary.id))
            .map(|summary| view_from_snapshot_entry(summary, fp.clone()))
            .collect())
    }

    async fn catalog(&self, vault_id: Uuid) -> VaultResult<VaultCatalog> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard.discover_catalog().await
    }

    async fn apply_edit(
        &self,
        vault_id: Uuid,
        request_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard.agent_edit(request_id, spec.clone()).await
    }

    async fn apply_owner_edit(
        &self,
        vault_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard.owner_edit(spec.clone()).await
    }

    async fn apply_edit_staged(
        &self,
        vault_id: Uuid,
        request_id: Uuid,
        spec: &VaultEditSpec,
        gate: &mut (dyn FnMut() -> bool + Send),
    ) -> VaultResult<EditCommitOutcome> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard
            .agent_edit_staged(request_id, spec.clone(), || async move { gate() })
            .await
    }

    async fn owner_snapshot(&self, vault_id: Uuid) -> VaultResult<OwnerSnapshot> {
        let worker = self.worker(vault_id)?;
        let guard = worker.lock().await;
        guard.snapshot().await
    }

    async fn lock_vault(&self, vault_id: Uuid) -> VaultResult<()> {
        if let Some(worker) = self.remove_worker(vault_id) {
            let guard = worker.lock().await;
            guard.shutdown().await;
        }
        Ok(())
    }
}

/// Deterministic in-process [`VaultSecretProvider`] backed by real [`KdbxVault`] instances.
///
/// Designed for unit and E2E integration tests and embedded single-process execution.
#[derive(Default)]
pub struct InProcessKdbxProvider {
    vaults: RwLock<HashMap<Uuid, KdbxVault>>,
    read_only_notes_override: RwLock<HashMap<(Uuid, Uuid), String>>,
}

impl InProcessKdbxProvider {
    /// Creates an empty in-process vault registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an unlocked [`KdbxVault`] under `vault_id`.
    pub fn insert_vault(&self, vault_id: Uuid, vault: KdbxVault) {
        self.vaults.write().insert(vault_id, vault);
    }

    /// Removes and locks `vault_id`.
    pub fn lock_and_remove(&self, vault_id: Uuid) -> Option<KdbxVault> {
        self.vaults.write().remove(&vault_id)
    }

    /// Returns whether `vault_id` is unlocked in this provider.
    pub fn has_vault(&self, vault_id: Uuid) -> bool {
        self.vaults.read().contains_key(&vault_id)
    }

    /// Executes a closure against a mutable reference to `vault_id` (useful in tests).
    pub fn with_vault_mut<R>(
        &self,
        vault_id: Uuid,
        f: impl FnOnce(&mut KdbxVault) -> VaultResult<R>,
    ) -> VaultResult<R> {
        let mut guard = self.vaults.write();
        let vault = guard
            .get_mut(&vault_id)
            .ok_or_else(|| VaultError::NotFound(format!("Vault {vault_id} is locked.")))?;
        f(vault)
    }

    /// Executes a closure against a shared reference to `vault_id`.
    pub fn with_vault<R>(
        &self,
        vault_id: Uuid,
        f: impl FnOnce(&KdbxVault) -> VaultResult<R>,
    ) -> VaultResult<R> {
        let guard = self.vaults.read();
        let vault = guard
            .get(&vault_id)
            .ok_or_else(|| VaultError::NotFound(format!("Vault {vault_id} is locked.")))?;
        f(vault)
    }

    /// Optional deterministic test hook to override notes inspection.
    pub fn set_notes_override(&self, vault_id: Uuid, entry_id: Uuid, notes: String) {
        self.read_only_notes_override
            .write()
            .insert((vault_id, entry_id), notes);
    }
}

fn entry_view_from_kdbx(vault: &KdbxVault, entry_id: Uuid) -> VaultResult<VaultEntryView> {
    let snap = vault.owner_snapshot();
    let summary = snap
        .entries
        .into_iter()
        .find(|e| e.id == entry_id)
        .ok_or_else(|| VaultError::NotFound(format!("Entry {entry_id} is unavailable.")))?;
    let fp = if vault.fingerprint().is_empty() {
        None
    } else {
        Some(vault.fingerprint().to_owned())
    };
    Ok(view_from_snapshot_entry(summary, fp))
}

#[async_trait]
impl VaultSecretProvider for InProcessKdbxProvider {
    async fn get_secret(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        purpose: SecretPurpose,
    ) -> VaultResult<SecretPayload> {
        self.with_vault(vault_id, |vault| match purpose {
            SecretPurpose::Password => {
                let snap = vault.owner_snapshot();
                let username = snap
                    .entries
                    .into_iter()
                    .find(|e| e.id == entry_id)
                    .map(|e| e.username)
                    .unwrap_or_default();
                let pw: Zeroizing<String> = vault.entry_password(entry_id)?;
                Ok(SecretPayload::Password {
                    username,
                    password: SecretText::from_zeroizing(pw),
                })
            }
            SecretPurpose::Notes => {
                let notes = vault.entry_notes(entry_id)?;
                Ok(SecretPayload::Notes { notes })
            }
            SecretPurpose::Totp => {
                let (raw_seed, settings) = vault.entry_totp_secret(entry_id)?;
                Ok(SecretPayload::Totp {
                    totp_secret: SecretText::from_zeroizing(raw_seed),
                    settings,
                })
            }
            SecretPurpose::CustomAttribute { ref name } => {
                let val = vault.entry_custom_attribute(entry_id, name)?;
                Ok(SecretPayload::CustomAttribute {
                    name: name.clone(),
                    value: SecretText::from_zeroizing(val),
                })
            }
            SecretPurpose::Attachment { ref name } => {
                let data = vault.entry_attachment(entry_id, name)?;
                let b64 = crate::util::encode_base64(&data);
                Ok(SecretPayload::Attachment {
                    name: name.clone(),
                    data_base64: SecretText::new(b64),
                })
            }
            SecretPurpose::SshCredentials {
                sudo_entry_id,
                ref attachment_name,
            } => {
                let creds: SshCredentials =
                    vault.ssh_credentials(entry_id, sudo_entry_id, attachment_name.as_deref())?;
                Ok(SecretPayload::SshCredentials(creds))
            }
        })
    }

    async fn read_entry_view(&self, vault_id: Uuid, entry_id: Uuid) -> VaultResult<VaultEntryView> {
        let mut view = self.with_vault(vault_id, |vault| entry_view_from_kdbx(vault, entry_id))?;
        if let Some(override_notes) = self
            .read_only_notes_override
            .read()
            .get(&(vault_id, entry_id))
            .cloned()
        {
            view.notes = override_notes;
        }
        Ok(view)
    }

    async fn list_entry_views(
        &self,
        vault_id: Uuid,
        entry_ids: &[Uuid],
    ) -> VaultResult<Vec<VaultEntryView>> {
        self.with_vault(vault_id, |vault| {
            let mut views = Vec::new();
            for &entry_id in entry_ids {
                if let Ok(view) = entry_view_from_kdbx(vault, entry_id) {
                    views.push(view);
                }
            }
            Ok(views)
        })
    }

    async fn catalog(&self, vault_id: Uuid) -> VaultResult<VaultCatalog> {
        self.with_vault(vault_id, |vault| Ok(vault.discover_catalog()))
    }

    async fn apply_edit(
        &self,
        vault_id: Uuid,
        _request_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        self.with_vault_mut(vault_id, |vault| {
            if vault.path().is_some() {
                let staged = vault.stage_edit(spec, true)?;
                staged.commit(vault)
            } else {
                let (id, rotated) = vault.apply_edit_in_memory(spec, true)?;
                Ok(EditCommitOutcome {
                    id,
                    fingerprint: vault.fingerprint().to_owned(),
                    snapshot: vault.owner_snapshot(),
                    durable: false,
                    credential_rotated: rotated,
                })
            }
        })
    }

    async fn apply_owner_edit(
        &self,
        vault_id: Uuid,
        spec: &VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        self.with_vault_mut(vault_id, |vault| {
            if vault.path().is_some() {
                let staged = vault.stage_edit(spec, false)?;
                staged.commit(vault)
            } else {
                let (id, rotated) = vault.apply_edit_in_memory(spec, false)?;
                Ok(EditCommitOutcome {
                    id,
                    fingerprint: vault.fingerprint().to_owned(),
                    snapshot: vault.owner_snapshot(),
                    durable: false,
                    credential_rotated: rotated,
                })
            }
        })
    }

    async fn apply_edit_staged(
        &self,
        vault_id: Uuid,
        _request_id: Uuid,
        spec: &VaultEditSpec,
        gate: &mut (dyn FnMut() -> bool + Send),
    ) -> VaultResult<EditCommitOutcome> {
        self.with_vault_mut(vault_id, |vault| {
            if vault.path().is_some() {
                let staged = vault.stage_edit(spec, true)?;
                if !gate() {
                    return Err(VaultError::Cancelled);
                }
                staged.commit(vault)
            } else {
                // Validate edit on a snapshot/in-memory check first? In-memory vaults have no disk staging.
                if !gate() {
                    return Err(VaultError::Cancelled);
                }
                let (id, rotated) = vault.apply_edit_in_memory(spec, true)?;
                Ok(EditCommitOutcome {
                    id,
                    fingerprint: vault.fingerprint().to_owned(),
                    snapshot: vault.owner_snapshot(),
                    durable: false,
                    credential_rotated: rotated,
                })
            }
        })
    }

    async fn owner_snapshot(&self, vault_id: Uuid) -> VaultResult<OwnerSnapshot> {
        self.with_vault(vault_id, |vault| Ok(vault.owner_snapshot()))
    }

    async fn lock_vault(&self, vault_id: Uuid) -> VaultResult<()> {
        if let Some(mut v) = self.lock_and_remove(vault_id) {
            v.lock();
        }
        Ok(())
    }
}
