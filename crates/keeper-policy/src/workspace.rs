//! Owner vault registry (`workspace.json`), keyring cleanup journal,
//! credential revision/nonce rotation, and runtime policy state.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::discovery::{
    DiscoveryCatalog, DiscoveryEntry, DiscoveryGroup, DiscoverySource, DiscoveryVaultInput,
};
use crate::error::{PolicyError, PolicyResult};
use crate::settings::{
    read_strict_json_file, uuid_text, validate_label, write_private_json, AccessSettings,
    AccessStore, DesktopNotificationsStore, IntoGuestAutoApprovalKey, IntoReviewActionKey,
    IntoScopedAutoApprovalKey, SavedAction, MAX_TOKEN_LIFESPAN_DAYS, MIN_TOKEN_LIFESPAN_DAYS,
};

/// Domain separator prefix matching `workspace.py:Registration.credential_revision` and
/// `keeper-vault/src/revision.rs`.
pub const CREDENTIAL_REVISION_PREFIX: &str = "Keeper credential-use revision v1";

/// Vault target file paths (`database` and optional `key_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTarget {
    pub database: PathBuf,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

/// Saved action binding with its compatibility revision UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub action: SavedAction,
    pub revision: Uuid,
}

fn serialize_nonces<S>(nonces: &BTreeMap<Uuid, Uuid>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let pairs: Vec<(Uuid, Uuid)> = nonces.iter().map(|(k, v)| (*k, *v)).collect();
    pairs.serialize(serializer)
}

fn deserialize_nonces<'de, D>(deserializer: D) -> Result<BTreeMap<Uuid, Uuid>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NonceRepr {
        Pairs(Vec<(Uuid, Uuid)>),
        Map(BTreeMap<Uuid, Uuid>),
    }
    match NonceRepr::deserialize(deserializer)? {
        NonceRepr::Pairs(pairs) => {
            let mut map = BTreeMap::new();
            for (entry, nonce) in pairs {
                if map.insert(entry, nonce).is_some() {
                    return Err(serde::de::Error::custom(
                        "Duplicate credential approval revisions.",
                    ));
                }
            }
            Ok(map)
        }
        NonceRepr::Map(map) => Ok(map),
    }
}

/// Registered KeePass database record persisted in `workspace.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub id: Uuid,
    pub name: String,
    #[serde(flatten)]
    pub target: VaultTarget,
    #[serde(default)]
    pub identity: Option<Uuid>,
    #[serde(default)]
    pub item: Option<String>,
    #[serde(default)]
    pub bindings: Vec<Binding>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub credential_epoch: Option<Uuid>,
    #[serde(
        default,
        serialize_with = "serialize_nonces",
        deserialize_with = "deserialize_nonces"
    )]
    pub credential_nonces: BTreeMap<Uuid, Uuid>,
}

impl Registration {
    /// Validates label and saved bindings for this registration.
    pub fn validated(mut self) -> PolicyResult<Self> {
        validate_label(&self.name, 160)?;
        let mut validated_bindings = Vec::with_capacity(self.bindings.len());
        for b in self.bindings.drain(..) {
            validated_bindings.push(Binding {
                action: b.action.validated()?,
                revision: b.revision,
            });
        }
        self.bindings = validated_bindings;
        Ok(self)
    }

    /// Computes deterministic SHA-256 credential-use revision digest for `entry`,
    /// matching `workspace.py:Registration.credential_revision` and `keeper-vault::revision`.
    pub fn credential_revision(&self, entry: Uuid) -> String {
        let epoch = self.credential_epoch.unwrap_or(self.id);
        let epoch_str = uuid_text(epoch);
        let entry_str = uuid_text(entry);
        let nonce_str = self
            .credential_nonces
            .get(&entry)
            .map(|n| uuid_text(*n))
            .unwrap_or_default();

        let mut hasher = Sha256::new();
        hasher.update(CREDENTIAL_REVISION_PREFIX.as_bytes());
        hasher.update(b"\0");
        hasher.update(epoch_str.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry_str.as_bytes());
        hasher.update(b"\0");
        hasher.update(nonce_str.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Looks up a saved action binding by `(entry, action_id)`.
    pub fn binding(&self, entry: Uuid, action_id: &str) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|b| b.action.entry == entry && b.action.id == action_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkspaceFile {
    version: u32,
    pending: Vec<String>,
    vaults: Vec<Registration>,
}

/// Entry metadata held inside an unlocked vault snapshot (`Unlocked.entries`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockedEntrySnapshot {
    pub id: Uuid,
    pub title: String,
    pub group: Uuid,
    pub group_path: Vec<String>,
    pub username: String,
    pub url: String,
    pub has_totp: bool,
    pub custom_attribute_keys: Vec<String>,
    pub attachments: Vec<String>,
    pub created: Option<i64>,
    pub modified: Option<i64>,
}

/// Recycle bin metadata inside an unlocked vault snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinInfo {
    pub enabled: bool,
    pub path: Vec<String>,
}

/// Unlocked vault session view mirrored by [`Workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockedVaultSnapshot {
    pub groups: Vec<DiscoveryGroup>,
    pub entries: Vec<UnlockedEntrySnapshot>,
    pub discovery_entries: Vec<DiscoveryEntry>,
    pub recycle_bin: Option<RecycleBinInfo>,
    pub available: bool,
    pub session_seq: u64,
}

impl UnlockedVaultSnapshot {
    /// Constructs a new unlocked vault snapshot and indexes its [`DiscoveryEntry`] list.
    pub fn new(
        groups: Vec<DiscoveryGroup>,
        entries: Vec<UnlockedEntrySnapshot>,
        recycle_bin: Option<RecycleBinInfo>,
    ) -> Self {
        let discovery_entries = entries
            .iter()
            .map(|e| DiscoveryEntry {
                id: e.id,
                title: e.title.clone(),
                group: e.group,
            })
            .collect();
        Self {
            groups,
            entries,
            discovery_entries,
            recycle_bin,
            available: true,
            session_seq: 0,
        }
    }

    /// Converts entries into [`DiscoveryEntry`] items for [`DiscoveryCatalog`].
    pub fn discovery_entries(&self) -> Vec<DiscoveryEntry> {
        self.discovery_entries.clone()
    }
}

/// Returns non-root groups paired with their visible tree paths in depth-first vault order
/// (`workspace.py:ordered_groups`).
pub fn ordered_groups(groups: &[DiscoveryGroup]) -> Vec<(&DiscoveryGroup, Vec<String>)> {
    let mut children: HashMap<Option<Uuid>, Vec<&DiscoveryGroup>> = HashMap::new();
    for group in groups {
        children.entry(group.parent).or_default().push(group);
    }

    let mut stack: Vec<(&DiscoveryGroup, Vec<String>)> = Vec::new();
    if let Some(roots) = children.get(&None) {
        for root in roots {
            if let Some(top_children) = children.get(&Some(root.id)) {
                for child in top_children.iter().rev() {
                    stack.push((child, Vec::new()));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    while let Some((group, mut parent_path)) = stack.pop() {
        if !visited.insert(group.id) {
            continue;
        }
        let segment = if group.name.is_empty() {
            "(Untitled group)".to_owned()
        } else {
            group.name.clone()
        };
        parent_path.push(segment);
        out.push((group, parent_path.clone()));
        if let Some(sub) = children.get(&Some(group.id)) {
            for child in sub.iter().rev() {
                stack.push((child, parent_path.clone()));
            }
        }
    }
    out
}

/// Resolves the hierarchical path of `group_id` from `ordered_groups`, or empty if not found.
pub fn group_location(groups: &[DiscoveryGroup], group_id: Uuid) -> Vec<String> {
    ordered_groups(groups)
        .into_iter()
        .find(|(g, _)| g.id == group_id)
        .map(|(_, path)| path)
        .unwrap_or_default()
}

/// Persistent vault registry and keyring cleanup journal (`workspace.json`).
#[derive(Debug, Clone)]
pub struct WorkspaceRegistry {
    path: PathBuf,
    registrations: Vec<Registration>,
    pending: Vec<String>,
}

impl WorkspaceRegistry {
    /// Opens or initializes `workspace.json` at `path`.
    pub fn open(path: impl Into<PathBuf>) -> PolicyResult<Self> {
        let path = path.into();
        let Some(value) = read_strict_json_file(&path)? else {
            return Ok(Self {
                path,
                registrations: Vec::new(),
                pending: Vec::new(),
            });
        };
        let parsed: WorkspaceFile = serde_json::from_value(value).map_err(|err| {
            PolicyError::Settings(format!("Vault registry could not be read: {err}"))
        })?;
        if parsed.version != 1 {
            return Err(PolicyError::Settings(
                "Vault registry could not be read: unsupported version".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        let mut registrations = Vec::with_capacity(parsed.vaults.len());
        for reg in parsed.vaults {
            let reg = reg.validated()?;
            if !seen.insert(reg.id) {
                return Err(PolicyError::Settings(
                    "Vault registry could not be read: duplicate vault ID".to_owned(),
                ));
            }
            registrations.push(reg);
        }
        Ok(Self {
            path,
            registrations,
            pending: parsed.pending,
        })
    }

    /// Returns the `workspace.json` file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the pending keyring cleanup journal items.
    pub fn pending(&self) -> &[String] {
        &self.pending
    }

    /// Returns all registered vaults in registration order.
    pub fn registrations(&self) -> &[Registration] {
        &self.registrations
    }

    /// Looks up a vault registration by UUID.
    pub fn get(&self, id: Uuid) -> Option<&Registration> {
        self.registrations.iter().find(|r| r.id == id)
    }

    /// Atomically persists `workspace.json`.
    pub fn save(&self) -> PolicyResult<()> {
        let file = WorkspaceFile {
            version: 1,
            pending: self.pending.clone(),
            vaults: self.registrations.clone(),
        };
        write_private_json(&self.path, &file)
    }

    /// Inserts or replaces a registration and saves `workspace.json`.
    pub fn upsert(&mut self, reg: Registration) -> PolicyResult<()> {
        let reg = reg.validated()?;
        if let Some(pos) = self.registrations.iter().position(|r| r.id == reg.id) {
            self.registrations[pos] = reg;
        } else {
            self.registrations.push(reg);
        }
        self.save()
    }

    /// Journals a new keyring item in `pending` BEFORE writing the secret to OS Credential Manager.
    pub fn journal_keyring_item(&mut self, item: impl Into<String>) -> PolicyResult<()> {
        let item = item.into();
        if !self.pending.contains(&item) {
            self.pending.push(item);
        }
        self.save()
    }

    /// Atomically commits a registration update while clearing `clear_pending` from the cleanup
    /// journal and retiring `retire_old` into `pending` if distinct (`workspace.py:261-266`).
    pub fn commit_registration_with_keyring(
        &mut self,
        reg: Registration,
        clear_pending: Option<&str>,
        retire_old: Option<&str>,
    ) -> PolicyResult<()> {
        let reg = reg.validated()?;
        if let Some(clear) = clear_pending {
            self.pending.retain(|item| item != clear);
        }
        if let Some(old) = retire_old {
            if reg.item.as_deref() != Some(old) && !self.pending.iter().any(|i| i == old) {
                self.pending.push(old.to_owned());
            }
        }
        if let Some(pos) = self.registrations.iter().position(|r| r.id == reg.id) {
            self.registrations[pos] = reg;
        } else {
            self.registrations.push(reg);
        }
        self.save()
    }

    /// Retires any saved keyring item for `vault_id`, clears `reg.item`, and runs cleanup.
    pub fn forget_keyring_item<F>(&mut self, vault_id: Uuid, remove_fn: F) -> PolicyResult<usize>
    where
        F: FnMut(&str) -> PolicyResult<()>,
    {
        if let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) {
            if let Some(item) = reg.item.take() {
                if !self.pending.contains(&item) {
                    self.pending.push(item);
                }
                self.save()?;
            }
        }
        self.cleanup_pending(remove_fn)
    }

    /// Removes `vault_id` from the registry, journals its keyring `item` in `pending`,
    /// saves `workspace.json`, and attempts keyring cleanup.
    pub fn remove<F>(&mut self, vault_id: Uuid, remove_fn: F) -> PolicyResult<Option<Registration>>
    where
        F: FnMut(&str) -> PolicyResult<()>,
    {
        let Some(pos) = self.registrations.iter().position(|r| r.id == vault_id) else {
            return Ok(None);
        };
        let removed = self.registrations.remove(pos);
        if let Some(ref item) = removed.item {
            if !self.pending.contains(item) {
                self.pending.push(item.clone());
            }
        }
        self.save()?;
        let _ = self.cleanup_pending(remove_fn);
        Ok(Some(removed))
    }

    /// Retries deletion of every item in the `pending` keyring cleanup journal.
    ///
    /// Items that fail with [`PolicyError::Keyring`] remain in `pending` for future retry;
    /// succeeded items are pruned and `workspace.json` is saved after each removal.
    pub fn cleanup_pending<F>(&mut self, mut remove_fn: F) -> PolicyResult<usize>
    where
        F: FnMut(&str) -> PolicyResult<()>,
    {
        let snapshot = self.pending.clone();
        let mut removed = 0usize;
        for item in snapshot {
            match remove_fn(&item) {
                Ok(()) => {
                    self.pending.retain(|p| p != &item);
                    self.save()?;
                    removed += 1;
                }
                Err(PolicyError::Keyring(_)) => continue,
                Err(other) => return Err(other),
            }
        }
        Ok(removed)
    }

    /// Renames a registered vault display label.
    pub fn rename(&mut self, vault_id: Uuid, new_name: &str) -> PolicyResult<()> {
        validate_label(new_name, 160)?;
        let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) else {
            return Err(PolicyError::Vault(
                "Vault registration not found.".to_owned(),
            ));
        };
        reg.name = new_name.to_owned();
        self.save()
    }

    /// Rotates `credential_epoch`, clears `credential_nonces`, and bumps all `Binding.revision`s
    /// when an external KDBX file fingerprint change is detected on unlock (`workspace.py:257-260`).
    ///
    /// Returns `true` if the fingerprint changed and credentials were rotated.
    pub fn on_unlock_fingerprint_changed(
        &mut self,
        vault_id: Uuid,
        new_fingerprint: &str,
    ) -> PolicyResult<bool> {
        let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) else {
            return Err(PolicyError::Vault(
                "Vault registration not found.".to_owned(),
            ));
        };
        let changed = reg.fingerprint.as_deref() != Some(new_fingerprint);
        if changed {
            if reg.fingerprint.is_some() {
                for binding in &mut reg.bindings {
                    binding.revision = Uuid::new_v4();
                }
                reg.credential_epoch = Some(Uuid::new_v4());
                reg.credential_nonces.clear();
            }
            reg.fingerprint = Some(new_fingerprint.to_owned());
            self.save()?;
        }
        Ok(changed)
    }

    /// Invalidates all saved bindings and `credential_revision` for `entry_id` BEFORE
    /// publishing a KDBX save when `username` or `password` changed (`workspace.py:386-411`).
    ///
    /// Persists `workspace.json` and fsyncs its parent directory before returning.
    pub fn invalidate_entry_credentials(
        &mut self,
        vault_id: Uuid,
        entry_id: Uuid,
        old_username: &str,
        new_username: &str,
        password_changed: bool,
        generate_password: bool,
    ) -> PolicyResult<bool> {
        if new_username == old_username && !password_changed && !generate_password {
            return Ok(false);
        }
        let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) else {
            return Err(PolicyError::Vault(
                "Vault registration not found.".to_owned(),
            ));
        };
        for binding in &mut reg.bindings {
            if binding.action.entry == entry_id {
                binding.revision = Uuid::new_v4();
            }
        }
        reg.credential_nonces.insert(entry_id, Uuid::new_v4());
        self.save()?;
        fsync_parent_dir(&self.path)?;
        Ok(true)
    }

    /// Saves or updates a [`SavedAction`] binding, preserving `revision` when `scope_key` matches.
    pub fn save_binding(
        &mut self,
        vault_id: Uuid,
        action: SavedAction,
        original_action_id: Option<&str>,
    ) -> PolicyResult<Uuid> {
        let action = action.validated()?;
        let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) else {
            return Err(PolicyError::Vault(
                "Vault registration not found.".to_owned(),
            ));
        };
        let old_idx = original_action_id.and_then(|orig| {
            reg.bindings
                .iter()
                .position(|b| b.action.entry == action.entry && b.action.id == orig)
        });
        let dup_idx = reg
            .bindings
            .iter()
            .position(|b| b.action.entry == action.entry && b.action.id == action.id);
        if dup_idx.is_some() && dup_idx != old_idx {
            return Err(PolicyError::Validation(
                "This entry already has that action ID.".to_owned(),
            ));
        }

        let revision = match old_idx {
            Some(idx) if reg.bindings[idx].action.scope_key() == action.scope_key() => {
                reg.bindings[idx].revision
            }
            _ => Uuid::new_v4(),
        };
        if let Some(idx) = old_idx {
            reg.bindings.remove(idx);
        }
        reg.bindings.push(Binding { action, revision });
        self.save()?;
        Ok(revision)
    }

    /// Removes a saved action binding for `(entry_id, action_id)`.
    pub fn remove_binding(
        &mut self,
        vault_id: Uuid,
        entry_id: Uuid,
        action_id: &str,
    ) -> PolicyResult<bool> {
        let Some(reg) = self.registrations.iter_mut().find(|r| r.id == vault_id) else {
            return Err(PolicyError::Vault(
                "Vault registration not found.".to_owned(),
            ));
        };
        let before = reg.bindings.len();
        reg.bindings
            .retain(|b| !(b.action.entry == entry_id && b.action.id == action_id));
        if reg.bindings.len() != before {
            self.save()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn fsync_parent_dir(path: &Path) -> PolicyResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent).map_err(|_| {
            PolicyError::Settings(
                "Could not save the new credential approval revision safely.".to_owned(),
            )
        })?;
        dir.sync_all().map_err(|_| {
            PolicyError::Settings(
                "Could not save the new credential approval revision safely.".to_owned(),
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

/// Complete owner policy workspace combining `access.json`, `desktop-notifications.json`,
/// `workspace.json`, `discovery.json`, and active unlocked vault snapshots (`workspace.py:Workspace`).
#[derive(Debug)]
pub struct Workspace {
    pub directory: PathBuf,
    pub access_store: AccessStore,
    pub notifications_store: DesktopNotificationsStore,
    pub settings: AccessSettings,
    pub registry: WorkspaceRegistry,
    pub discovery: DiscoveryCatalog,
    pub sessions: HashMap<Uuid, UnlockedVaultSnapshot>,
    pub opening: BTreeSet<Uuid>,
    pub editing: BTreeSet<Uuid>,
    pub paused: bool,
    pub generation: u64,
    pub owner_generation: u64,
    next_session_seq: u64,
}

impl Workspace {
    /// Loads `access.json`, `desktop-notifications.json`, `workspace.json`, and `discovery.json`
    /// from `directory`.
    pub fn open(directory: impl Into<PathBuf>) -> PolicyResult<Self> {
        let directory = directory.into();
        let access_store = AccessStore::new(directory.join("access.json"));
        let notifications_store =
            DesktopNotificationsStore::new(directory.join("desktop-notifications.json"));
        let settings = access_store.read()?;
        let paused = settings.agent_paused;
        let registry = WorkspaceRegistry::open(directory.join("workspace.json"))?;
        let discovery = DiscoveryCatalog::open(directory.join("discovery.json"));

        Ok(Self {
            directory,
            access_store,
            notifications_store,
            settings,
            registry,
            discovery,
            sessions: HashMap::new(),
            opening: BTreeSet::new(),
            editing: BTreeSet::new(),
            paused,
            generation: 0,
            owner_generation: 0,
            next_session_seq: 1,
        })
    }

    /// Registers an active unlocked vault snapshot and updates `discovery.json`.
    pub fn set_unlocked_session(&mut self, vault_id: Uuid, mut snapshot: UnlockedVaultSnapshot) {
        snapshot.session_seq = self.next_session_seq;
        self.next_session_seq += 1;
        let d_entries = snapshot.discovery_entries();
        let d_groups = snapshot.groups.clone();
        self.sessions.insert(vault_id, snapshot);
        self.discovery.remember(vault_id, d_groups, d_entries);
    }

    /// Locks one vault session.
    pub fn lock(&mut self, vault_id: Uuid) {
        self.opening.remove(&vault_id);
        self.sessions.remove(&vault_id);
    }

    /// Locks all vault sessions and pauses agent access without altering `access.json` (`workspace.py:lock_all`).
    pub fn lock_all(&mut self) {
        self.owner_generation += 1;
        let _ = self.pause(true, false);
        self.opening.clear();
        self.sessions.clear();
    }

    /// Returns an active session if the vault is unlocked, available, and not currently editing.
    pub fn session(&self, vault_id: Uuid) -> Option<&UnlockedVaultSnapshot> {
        if self.editing.contains(&vault_id) {
            return None;
        }
        self.owner_session(vault_id)
    }

    /// Returns an unlocked session even during editing when `available == true`.
    pub fn owner_session(&self, vault_id: Uuid) -> Option<&UnlockedVaultSnapshot> {
        self.sessions.get(&vault_id).filter(|s| s.available)
    }

    /// Computes `credential_revision` for `(vault_id, entry_id)`.
    pub fn credential_revision(&self, vault_id: Uuid, entry_id: Uuid) -> Option<String> {
        self.registry
            .get(vault_id)
            .map(|r| r.credential_revision(entry_id))
    }

    /// Returns `true` if `operation` requires owner review under current settings.
    ///
    /// Unknown string keys fail closed (`true`).
    pub fn requires_review(&self, operation: impl IntoReviewActionKey) -> bool {
        self.settings.requires_review(operation)
    }

    /// Toggles `review_usage` and persists `access.json`, bumping `generation` when turning on.
    pub fn set_review_usage(&mut self, reviewed: bool) -> PolicyResult<()> {
        if self.settings.review_usage != reviewed {
            let mut next = self.access_store.read()?;
            next.review_usage = reviewed;
            self.access_store.write(&next)?;
            self.settings.review_usage = reviewed;
            if reviewed {
                self.generation += 1;
            }
        }
        Ok(())
    }

    /// Toggles a `review_actions` (or `read_results`) setting and persists `access.json`.
    pub fn set_review_action(
        &mut self,
        operation: impl IntoReviewActionKey + Copy,
        reviewed: bool,
    ) -> PolicyResult<()> {
        let mut preview = self.settings.clone();
        if preview.set_review_action(operation, reviewed)? {
            let mut persisted = self.access_store.read()?;
            persisted.set_review_action(operation, reviewed)?;
            self.access_store.write(&persisted)?;
            self.settings = preview;
            if reviewed {
                self.generation += 1;
            }
        }
        Ok(())
    }

    /// Returns `true` when `setting` (one of the 9 token danger options) is enabled.
    pub fn token_auto_approval_enabled(&self, setting: &str) -> bool {
        self.settings.token_auto_approval_enabled(setting)
    }

    /// Returns `true` when guest auto-approval for `operation` is enabled.
    pub fn guest_auto_approval_enabled(&self, operation: impl IntoGuestAutoApprovalKey) -> bool {
        self.settings.guest_auto_approval_enabled(operation)
    }

    /// Checks whether transport prerequisites are satisfied for `operation`.
    pub fn scoped_auto_approval_available(
        &self,
        operation: impl IntoScopedAutoApprovalKey,
    ) -> bool {
        self.settings.scoped_auto_approval_available(operation)
    }

    /// Returns `true` when `operation` is enabled and its transport prerequisites are satisfied.
    pub fn scoped_auto_approval_enabled(&self, operation: impl IntoScopedAutoApprovalKey) -> bool {
        self.settings.scoped_auto_approval_enabled(operation)
    }

    /// Sets `token_auto_approval_acknowledged`, resetting all 9 danger options to `false` on change,
    /// and persisting `access.json`.
    pub fn acknowledge_token_auto_approval(&mut self, acknowledged: bool) -> PolicyResult<()> {
        if self.settings.token_auto_approval_acknowledged == acknowledged && acknowledged {
            return Ok(());
        }
        let mut persisted = self.access_store.read()?;
        let had_enabled = persisted.set_token_auto_approval_acknowledged(acknowledged);
        self.access_store.write(&persisted)?;
        self.settings
            .set_token_auto_approval_acknowledged(acknowledged);
        if !acknowledged && had_enabled {
            self.generation += 1;
        }
        Ok(())
    }

    /// Sets one of the 9 token danger options (requiring `token_auto_approval_acknowledged` when enabling).
    pub fn set_token_auto_approval(&mut self, setting: &str, enabled: bool) -> PolicyResult<()> {
        let mut preview = self.settings.clone();
        if preview.set_token_auto_approval(setting, enabled)? {
            let mut persisted = self.access_store.read()?;
            persisted.set_token_auto_approval(setting, enabled)?;
            self.access_store.write(&persisted)?;
            self.settings = preview;
            if !enabled {
                self.generation += 1;
            }
        }
        Ok(())
    }

    /// Toggles a `auto_approve_scoped_actions` option and persists `access.json`.
    pub fn set_scoped_auto_approval(
        &mut self,
        operation: impl IntoScopedAutoApprovalKey + Copy,
        enabled: bool,
    ) -> PolicyResult<()> {
        let mut preview = self.settings.clone();
        if preview.set_scoped_auto_approval(operation, enabled)? {
            let mut persisted = self.access_store.read()?;
            persisted.set_scoped_auto_approval(operation, enabled)?;
            self.access_store.write(&persisted)?;
            self.settings = preview;
            if !enabled {
                self.generation += 1;
            }
        }
        Ok(())
    }

    /// Toggles a `auto_approve_guest_actions` option and persists `access.json`.
    pub fn set_guest_auto_approval(
        &mut self,
        operation: impl IntoGuestAutoApprovalKey + Copy,
        enabled: bool,
    ) -> PolicyResult<()> {
        let mut preview = self.settings.clone();
        if preview.set_guest_auto_approval(operation, enabled)? {
            let mut persisted = self.access_store.read()?;
            persisted.set_guest_auto_approval(operation, enabled)?;
            self.access_store.write(&persisted)?;
            self.settings = preview;
            if !enabled {
                self.generation += 1;
            }
        }
        Ok(())
    }

    /// Updates `token_lifespan_days` (`1..=365`) and persists `access.json`.
    pub fn set_token_lifespan_days(&mut self, days: u32) -> PolicyResult<()> {
        if !(MIN_TOKEN_LIFESPAN_DAYS..=MAX_TOKEN_LIFESPAN_DAYS).contains(&days) {
            return Err(PolicyError::Validation(format!(
                "Choose a token life span between {MIN_TOKEN_LIFESPAN_DAYS} and {MAX_TOKEN_LIFESPAN_DAYS} days."
            )));
        }
        let mut persisted = self.access_store.read()?;
        persisted.token_lifespan_days = days;
        self.access_store.write(&persisted)?;
        self.settings.token_lifespan_days = days;
        Ok(())
    }

    /// Updates `unlock_on_desktop_unlock` or `resume_on_desktop_unlock` and persists `access.json`.
    pub fn set_desktop_unlock_policy(&mut self, setting: &str, enabled: bool) -> PolicyResult<()> {
        let mut persisted = self.access_store.read()?;
        match setting {
            "unlock_on_desktop_unlock" => {
                persisted.unlock_on_desktop_unlock = enabled;
                self.settings.unlock_on_desktop_unlock = enabled;
            }
            "resume_on_desktop_unlock" => {
                persisted.resume_on_desktop_unlock = enabled;
                self.settings.resume_on_desktop_unlock = enabled;
            }
            _ => {
                return Err(PolicyError::Validation(
                    "Choose a desktop unlock setting.".to_owned(),
                ));
            }
        }
        self.access_store.write(&persisted)
    }

    /// Pauses or resumes agent access, optionally persisting `agent_paused` to `access.json`.
    pub fn pause(&mut self, paused: bool, persist: bool) -> PolicyResult<()> {
        if persist {
            let mut persisted = self.access_store.read()?;
            if persisted.agent_paused != paused {
                persisted.agent_paused = paused;
                self.access_store.write(&persisted)?;
            }
            self.settings.agent_paused = paused;
        }
        if self.paused != paused {
            self.paused = paused;
            self.generation += 1;
        }
        Ok(())
    }

    /// Queries the discovery catalog against this workspace's registrations & unlocked sessions.
    pub fn discover(
        &self,
        vault: Option<Uuid>,
        summary: bool,
        query: Option<&str>,
    ) -> PolicyResult<crate::discovery::DiscoveryResponse> {
        self.discovery.read(self, vault, summary, query)
    }
}

impl DiscoverySource for Workspace {
    fn discovery_vaults(&self) -> Vec<DiscoveryVaultInput<'_>> {
        self.registry
            .registrations()
            .iter()
            .map(|reg| {
                let session = self.owner_session(reg.id);
                DiscoveryVaultInput {
                    id: reg.id,
                    name: &reg.name,
                    unlocked_groups: session.map(|s| s.groups.as_slice()),
                    unlocked_entries: session.map(|s| s.discovery_entries.as_slice()),
                }
            })
            .collect()
    }
}
