//! KDBX 3.1 / 4 engine around `keepass` (`0.8.21`) with duplicate-UUID verification,
//! secret-scoped credential access, RecycleBin-checked CRUD, entry history preservation,
//! and atomic save (`ReplaceFileW` on Windows / `rename` + dir `sync_all` on Unix).
//!
//! ## `keepass` 0.8.21 Save Encryption Behavior
//!
//! Verified in `keepass-0.8.21/src/format/kdbx4/dump.rs`: every call to `Database::save`
//! generates fresh cryptographic randomness via `getrandom::fill` for:
//! - `master_seed` (32 bytes)
//! - `outer_iv` (cipher IV size)
//! - `inner_random_stream_key` (inner stream cipher key size)
//! - `kdf_seed` (32 bytes via `KdfConfig::get_kdf_and_seed`)
//!
//! and recomputes the header SHA-256, header HMAC, master key, inner protected stream,
//! compressed payload, outer ciphertext, and HMAC block stream from scratch.
//!
//! ## `keepass` 0.8.21 Entry Attachment Limitation
//!
//! `keepass` 0.8.21 parses KDBX4 `header_attachments` and KDBX3 `meta.binaries`, but its
//! XML entry parser (`format/xml_db/parse/entry.rs`) ignores `<Binary>` tags on `<Entry>`,
//! and `format/xml_db/dump/entry.rs` omits `<Binary>` when saving. To preserve accurate
//! attachment names/sizes in `owner_snapshot` and attachment reads in `ssh_credentials`,
//! `KdbxVault::open` calls `Database::get_xml` once ONLY when `header_attachments` or
//! `meta.binaries` is non-empty and extracts `<Entry>` `<Binary>` references directly.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::{Entry, Group, History, MemoryProtection, Times, Value};
use keepass::{Database, DatabaseKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempFileBuilder, NamedTempFile};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{VaultError, VaultResult};
use crate::revision::bytes_fingerprint;
use crate::secret::{SecretBytes, SecretText};

/// Maximum length in characters for titles, names, URLs, and passwords.
pub const MAX_FIELD_CHARS: usize = 4096;

/// Maximum serialized worker response / snapshot size (1 MiB, matching Linux `RESPONSE_LIMIT`).
pub const RESPONSE_LIMIT: usize = 1_048_576;

const RESERVED_ENTRY_KEYS: &[&str] = &[
    "Title",
    "UserName",
    "Password",
    "URL",
    "Notes",
    "otp",
    "TOTP Seed",
    "TOTP Settings",
];

const RESERVED_TOTP_ATTRS: &[&str] = &["otp", "TOTP Seed", "TOTP Settings"];

/// Cross-platform file stamp used to detect external modifications between unlock and publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime_sec: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
    #[cfg(unix)]
    pub mode: u32,
    #[cfg(windows)]
    pub file_attributes: u32,
    #[cfg(windows)]
    pub created: Option<SystemTime>,
}

impl FileStamp {
    /// Capture file stamp from already-fetched metadata.
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
                mode: meta.mode(),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                file_attributes: meta.file_attributes(),
                created: meta.created().ok(),
            }
        }
    }

    /// Capture file stamp from a path on disk without following symlinks.
    pub fn from_path(path: &Path) -> VaultResult<Self> {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                VaultError::VaultChanged
            } else {
                VaultError::Io(err)
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(VaultError::VaultChanged);
        }
        Ok(Self::from_metadata(&meta))
    }
}

/// Non-secret key material held only when opened with `writable = true`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct VaultKeyMaterial {
    password: Option<Zeroizing<String>>,
    keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for VaultKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyMaterial")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "keyfile",
                &self.keyfile_bytes.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl VaultKeyMaterial {
    fn to_database_key(&self) -> VaultResult<DatabaseKey> {
        let mut key = DatabaseKey::new();
        if let Some(password) = &self.password {
            key = key.with_password(password.as_str());
        }
        if let Some(keyfile) = &self.keyfile_bytes {
            let mut slice = keyfile.as_slice();
            key = key
                .with_keyfile(&mut slice)
                .map_err(|err| VaultError::FormatOrCrypto(format!("Invalid key file: {err}")))?;
        }
        if key.is_empty() {
            return Err(VaultError::InvalidCredentials);
        }
        Ok(key)
    }
}

/// Non-secret TOTP configuration exposed in `owner_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSettings {
    pub digits: u32,
    pub period: u32,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_settings: Option<String>,
}

/// Attachment metadata (name + byte size, never content) exposed in `owner_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub name: String,
    pub size: usize,
}

/// In-memory resolved attachment belonging to an entry.
#[derive(Clone)]
struct EntryAttachment {
    name: String,
    data: SecretBytes,
}

impl fmt::Debug for EntryAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryAttachment")
            .field("name", &self.name)
            .field("size", &self.data.len())
            .finish()
    }
}

/// Recycle bin status and hierarchical path inside the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinInfo {
    pub enabled: bool,
    pub uuid: Option<Uuid>,
    pub path: Vec<String>,
}

/// Flat pre-order group representation with parent/children links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub id: Uuid,
    pub name: String,
    pub parent: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub children: Vec<Uuid>,
    pub entry_ids: Vec<Uuid>,
}

/// Recursive hierarchical group tree built from [`OwnerSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTreeNode {
    pub id: Uuid,
    pub name: String,
    pub parent: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub groups: Vec<GroupTreeNode>,
    pub entry_ids: Vec<Uuid>,
}

/// Secret-free entry metadata snapshot for vault owner UI/inspection.
///
/// Passwords, TOTP secrets, custom attribute values, and attachment payloads are
/// NEVER included in `EntrySnapshot` or its `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySnapshot {
    pub id: Uuid,
    pub group_id: Uuid,
    pub group_path: Vec<String>,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub has_totp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_settings: Option<TotpSettings>,
    pub custom_attribute_keys: Vec<String>,
    pub attachments: Vec<AttachmentMeta>,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub last_accessed: Option<i64>,
    pub expires_at: Option<i64>,
    pub expires: bool,
}

impl fmt::Debug for EntrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntrySnapshot")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("group_path", &self.group_path)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("notes_len", &self.notes.len())
            .field("has_totp", &self.has_totp)
            .field("totp_settings", &self.totp_settings)
            .field("custom_attribute_keys", &self.custom_attribute_keys)
            .field("attachments", &self.attachments)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .field("last_accessed", &self.last_accessed)
            .field("expires_at", &self.expires_at)
            .field("expires", &self.expires)
            .finish()
    }
}

/// Complete secret-free owner snapshot of all active (non-recycled) groups and entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerSnapshot {
    pub root_group_id: Uuid,
    pub groups: Vec<GroupSnapshot>,
    pub entries: Vec<EntrySnapshot>,
    pub recycle_bin: RecycleBinInfo,
}

impl OwnerSnapshot {
    /// Materialize the hierarchical group tree rooted at `root_group_id`.
    pub fn group_tree(&self) -> Option<GroupTreeNode> {
        let by_id: HashMap<Uuid, &GroupSnapshot> = self.groups.iter().map(|g| (g.id, g)).collect();
        fn build(id: Uuid, by_id: &HashMap<Uuid, &GroupSnapshot>) -> Option<GroupTreeNode> {
            let group = by_id.get(&id)?;
            let mut children = Vec::with_capacity(group.children.len());
            for child_id in &group.children {
                if let Some(child) = build(*child_id, by_id) {
                    children.push(child);
                }
            }
            Some(GroupTreeNode {
                id: group.id,
                name: group.name.clone(),
                parent: group.parent,
                notes: group.notes.clone(),
                groups: children,
                entry_ids: group.entry_ids.clone(),
            })
        }
        build(self.root_group_id, &by_id)
    }
}

/// Minimal group item for agent discovery catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogGroup {
    pub id: Uuid,
    pub name: String,
    pub parent: Option<Uuid>,
}

/// Minimal entry item for agent discovery catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: Uuid,
    pub title: String,
    pub group: Uuid,
}

/// Minimal non-secret discovery catalog (`discover` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCatalog {
    pub groups: Vec<CatalogGroup>,
    pub entries: Vec<CatalogEntry>,
}

/// Minimal scoped entry row (`entry_listing` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedEntryListing {
    pub id: Uuid,
    pub title: String,
    pub group_path: Vec<String>,
}

/// Parameters for creating an entry in [`KdbxVault::create_entry`].
#[derive(Clone, Default)]
pub struct CreateEntryInput {
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub generate_password: bool,
    pub allow_root: bool,
}

impl fmt::Debug for CreateEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateEntryInput")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("has_notes", &self.notes.is_some())
            .field("has_password", &self.password.is_some())
            .field("generate_password", &self.generate_password)
            .field("allow_root", &self.allow_root)
            .finish()
    }
}

/// Parameters for updating an entry in [`KdbxVault::update_entry`].
#[derive(Clone, Default)]
pub struct UpdateEntryInput {
    pub title: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub generate_password: bool,
}

impl fmt::Debug for UpdateEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateEntryInput")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("has_notes", &self.notes.is_some())
            .field("has_password", &self.password.is_some())
            .field("generate_password", &self.generate_password)
            .finish()
    }
}

/// Secret-scoped SSH credentials extracted from an entry (matches `vault_worker.py:ssh_credentials_payload`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshCredentials {
    pub username: String,
    pub password: SecretText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<SecretText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_password: Option<SecretText>,
}

impl fmt::Debug for SshCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshCredentials")
            .field("username", &self.username)
            .field("password", &self.password)
            .field("private_key", &self.private_key)
            .field("sudo_password", &self.sudo_password)
            .finish()
    }
}

/// Edit command executed directly or via two-phase staging.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultEditSpec {
    CreateGroup {
        parent_id: Option<Uuid>,
        name: String,
    },
    RenameGroup {
        group_id: Uuid,
        name: String,
    },
    MoveGroup {
        group_id: Uuid,
        parent_id: Option<Uuid>,
    },
    RecycleGroup {
        group_id: Uuid,
    },
    DeleteGroup {
        group_id: Uuid,
    },
    CreateEntry {
        parent_id: Uuid,
        title: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        url: String,
        #[serde(default)]
        notes: Option<String>,
        #[serde(default)]
        password: Option<SecretText>,
        #[serde(default)]
        generate_password: bool,
    },
    UpdateEntry {
        entry_id: Uuid,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        notes: Option<String>,
        #[serde(default)]
        password: Option<SecretText>,
        #[serde(default)]
        generate_password: bool,
    },
    MoveEntry {
        entry_id: Uuid,
        parent_id: Uuid,
    },
    RecycleEntry {
        entry_id: Uuid,
    },
    DeleteEntry {
        entry_id: Uuid,
    },
    ReplacePassword {
        entry_id: Uuid,
        #[serde(default)]
        password: Option<SecretText>,
        #[serde(default)]
        generate_password: bool,
    },
}

impl fmt::Debug for VaultEditSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateGroup { parent_id, name } => f
                .debug_struct("CreateGroup")
                .field("parent_id", parent_id)
                .field("name", name)
                .finish(),
            Self::RenameGroup { group_id, name } => f
                .debug_struct("RenameGroup")
                .field("group_id", group_id)
                .field("name", name)
                .finish(),
            Self::MoveGroup {
                group_id,
                parent_id,
            } => f
                .debug_struct("MoveGroup")
                .field("group_id", group_id)
                .field("parent_id", parent_id)
                .finish(),
            Self::RecycleGroup { group_id } => f
                .debug_struct("RecycleGroup")
                .field("group_id", group_id)
                .finish(),
            Self::DeleteGroup { group_id } => f
                .debug_struct("DeleteGroup")
                .field("group_id", group_id)
                .finish(),
            Self::CreateEntry {
                parent_id,
                title,
                username,
                url,
                notes,
                password,
                generate_password,
            } => f
                .debug_struct("CreateEntry")
                .field("parent_id", parent_id)
                .field("title", title)
                .field("username", username)
                .field("url", url)
                .field("has_notes", &notes.is_some())
                .field("has_password", &password.is_some())
                .field("generate_password", generate_password)
                .finish(),
            Self::UpdateEntry {
                entry_id,
                title,
                username,
                url,
                notes,
                password,
                generate_password,
            } => f
                .debug_struct("UpdateEntry")
                .field("entry_id", entry_id)
                .field("title", title)
                .field("username", username)
                .field("url", url)
                .field("has_notes", &notes.is_some())
                .field("has_password", &password.is_some())
                .field("generate_password", generate_password)
                .finish(),
            Self::MoveEntry {
                entry_id,
                parent_id,
            } => f
                .debug_struct("MoveEntry")
                .field("entry_id", entry_id)
                .field("parent_id", parent_id)
                .finish(),
            Self::RecycleEntry { entry_id } => f
                .debug_struct("RecycleEntry")
                .field("entry_id", entry_id)
                .finish(),
            Self::DeleteEntry { entry_id } => f
                .debug_struct("DeleteEntry")
                .field("entry_id", entry_id)
                .finish(),
            Self::ReplacePassword {
                entry_id,
                password,
                generate_password,
            } => f
                .debug_struct("ReplacePassword")
                .field("entry_id", entry_id)
                .field("has_password", &password.is_some())
                .field("generate_password", generate_password)
                .finish(),
        }
    }
}

/// Outcome returned when committing an edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditCommitOutcome {
    pub id: Uuid,
    pub fingerprint: String,
    pub snapshot: OwnerSnapshot,
    pub durable: bool,
    pub credential_rotated: bool,
}

/// Staged KDBX4 edit holding the encrypted candidate temp file ready for two-phase publish.
pub struct StagedEdit {
    candidate_db: Database,
    candidate_binary_refs: crate::kdbx_attachments::VaultBinaryRefs,
    staged_file: Option<NamedTempFile>,
    target_path: PathBuf,
    expected_stamp: FileStamp,
    preserve_permissions: fs::Permissions,
    new_fingerprint: String,
    snapshot: OwnerSnapshot,
    edited_id: Uuid,
    credential_rotated: bool,
}

impl fmt::Debug for StagedEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedEdit")
            .field("target_path", &self.target_path)
            .field("edited_id", &self.edited_id)
            .field("new_fingerprint", &self.new_fingerprint)
            .field("credential_rotated", &self.credential_rotated)
            .finish()
    }
}

impl StagedEdit {
    /// Atomically publish the staged encrypted database to disk and swap live vault state.
    pub fn commit(mut self, vault: &mut KdbxVault) -> VaultResult<EditCommitOutcome> {
        let staged = self.staged_file.take().ok_or(VaultError::Cancelled)?;

        let current_path = vault.path.as_deref().ok_or(VaultError::ReadOnly)?;
        if current_path != self.target_path.as_path() {
            return Err(VaultError::VaultChanged);
        }
        if vault.stamp.as_ref() != Some(&self.expected_stamp) {
            return Err(VaultError::VaultChanged);
        }

        let live_stamp = FileStamp::from_path(&self.target_path)?;
        if live_stamp != self.expected_stamp {
            return Err(VaultError::VaultChanged);
        }

        let durable = publish_temp_file(
            staged,
            &self.target_path,
            Some(self.preserve_permissions.clone()),
        )?;

        let new_stamp = FileStamp::from_path(&self.target_path)?;
        vault.database = std::mem::replace(
            &mut self.candidate_db,
            Database::new(DatabaseConfig::default()),
        );
        vault.entry_binary_refs = std::mem::take(&mut self.candidate_binary_refs);
        vault.fingerprint = self.new_fingerprint.clone();
        vault.stamp = Some(new_stamp);

        Ok(EditCommitOutcome {
            id: self.edited_id,
            fingerprint: self.new_fingerprint.clone(),
            snapshot: self.snapshot.clone(),
            durable,
            credential_rotated: self.credential_rotated,
        })
    }

    /// Discard the staged temp file without touching the live vault or file on disk.
    pub fn abort(mut self) {
        self.staged_file.take();
    }
}

/// Unlocked KeePass (KDBX 3.1 / 4) database wrapper with strict secret hygiene.
pub struct KdbxVault {
    database: Database,
    path: Option<PathBuf>,
    stamp: Option<FileStamp>,
    fingerprint: String,
    key: Option<VaultKeyMaterial>,
    attachments: HashMap<Uuid, Vec<EntryAttachment>>,
    entry_binary_refs: crate::kdbx_attachments::VaultBinaryRefs,
}

impl fmt::Debug for KdbxVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdbxVault")
            .field("root_uuid", &self.database.root.uuid)
            .field("version", &self.version_string())
            .field("fingerprint", &self.fingerprint)
            .field("writable", &self.is_writable())
            .field("path", &self.path)
            .finish()
    }
}

impl Drop for KdbxVault {
    fn drop(&mut self) {
        self.clear_memory();
    }
}

impl KdbxVault {
    /// Sensible fast KDBX4 Argon2id configuration suitable for tests and lightweight vaults.
    pub fn fast_test_config() -> DatabaseConfig {
        let mut cfg = DatabaseConfig::default();
        if let KdfConfig::Argon2 { version, .. } = cfg.kdf_config {
            cfg.kdf_config = KdfConfig::Argon2id {
                iterations: 1,
                memory: 64 * 1024, // 64 KiB in bytes (keepass divides by 1024)
                parallelism: 1,
                version,
            };
        }
        cfg
    }

    /// Interactive production default KDBX4 configuration (64 MiB Argon2id, 3 iterations).
    pub fn default_kdbx4_config() -> DatabaseConfig {
        let mut cfg = DatabaseConfig::default();
        if let KdfConfig::Argon2 { version, .. } = cfg.kdf_config {
            cfg.kdf_config = KdfConfig::Argon2id {
                iterations: 3,
                memory: 64 * 1024 * 1024, // 64 MiB in bytes
                parallelism: 2,
                version,
            };
        }
        cfg
    }

    /// Create a brand-new in-memory KDBX 4 database (call [`Self::save_to_new_file`] to persist).
    pub fn create_new(
        name: &str,
        config: DatabaseConfig,
        password: Zeroizing<String>,
        key_file: Option<&Path>,
        recycle_bin_enabled: bool,
    ) -> VaultResult<Self> {
        validate_xml_text(name, true, MAX_FIELD_CHARS)?;
        let keyfile_bytes = match key_file {
            Some(kf) => Some(read_regular_file_checked(kf, "key file")?.0),
            None => None,
        };
        let key_material = VaultKeyMaterial {
            password: Some(password),
            keyfile_bytes,
        };
        let _ = key_material.to_database_key()?;

        let mut db = Database::new(config);
        db.root.name = name.to_string();
        db.meta.generator = Some("Keeper".to_string());
        db.meta.database_name = Some(name.to_string());
        db.meta.database_name_changed = Some(Times::now());
        db.meta.memory_protection = Some(MemoryProtection::default());
        db.meta.history_max_items = Some(10);
        db.meta.recyclebin_enabled = Some(recycle_bin_enabled);
        db.meta.recyclebin_changed = Some(Times::now());

        Ok(Self {
            database: db,
            path: None,
            stamp: None,
            fingerprint: String::new(),
            key: Some(key_material),
            attachments: HashMap::new(),
            entry_binary_refs: crate::kdbx_attachments::VaultBinaryRefs::default(),
        })
    }

    /// Open and unlock a KDBX 3.1 or KDBX 4 database from disk using a `Zeroizing<String>` password
    /// and optional keyfile.
    pub fn open(
        path: impl AsRef<Path>,
        password: Zeroizing<String>,
        key_file: Option<&Path>,
        writable: bool,
    ) -> VaultResult<Self> {
        Self::open_with_optional_key(path, Some(password), key_file, writable)
    }

    /// Open and unlock a KDBX 3.1 or KDBX 4 database from disk with an optional password
    /// and optional keyfile (supports keyfile-only databases when `password` is `None`).
    pub fn open_with_optional_key(
        path: impl AsRef<Path>,
        password: Option<Zeroizing<String>>,
        key_file: Option<&Path>,
        writable: bool,
    ) -> VaultResult<Self> {
        let path = path.as_ref();
        let (raw_bytes, stamp) = read_regular_file_checked(path, "database")?;
        let keyfile_bytes = match key_file {
            Some(kf) => Some(read_regular_file_checked(kf, "key file")?.0),
            None => None,
        };

        let mut vault = Self::open_bytes(&raw_bytes, password, keyfile_bytes, writable)?;

        // Verify the file was not swapped while we were running KDF.
        let post_stamp = FileStamp::from_path(path)?;
        if post_stamp != stamp {
            return Err(VaultError::VaultChanged);
        }

        vault.path = Some(path.to_path_buf());
        vault.stamp = Some(stamp);
        Ok(vault)
    }

    /// Open and unlock a KDBX 3.1 or KDBX 4 database from raw in-memory bytes.
    pub fn open_bytes(
        raw_bytes: &[u8],
        password: Option<Zeroizing<String>>,
        keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
        writable: bool,
    ) -> VaultResult<Self> {
        let version = Database::get_version(&mut Cursor::new(raw_bytes))
            .map_err(|err| VaultError::FormatOrCrypto(err.to_string()))?;
        match version {
            keepass::config::DatabaseVersion::KDB3(_)
            | keepass::config::DatabaseVersion::KDB4(_) => {}
            other => {
                return Err(VaultError::UnsupportedVersion(other.to_string()));
            }
        }

        let mut key_material = VaultKeyMaterial {
            password,
            keyfile_bytes,
        };
        let db_key = key_material.to_database_key()?;

        let database = match Database::parse(raw_bytes, db_key) {
            Ok(db) => db,
            Err(keepass::error::DatabaseOpenError::Key(
                keepass::error::DatabaseKeyError::IncorrectKey,
            )) if key_material.password.as_ref().is_some_and(|p| p.is_empty())
                && key_material.keyfile_bytes.is_some() =>
            {
                // Support callers that pass "" with a keyfile for keyfile-only vaults.
                key_material.password = None;
                let fallback_key = key_material.to_database_key()?;
                Database::parse(raw_bytes, fallback_key).map_err(map_open_error)?
            }
            Err(err) => return Err(map_open_error(err)),
        };
        verify_unique_uuids(&database)?;

        let (attachments, entry_binary_refs) = if !database.header_attachments.is_empty()
            || !database.meta.binaries.binaries.is_empty()
        {
            let xml_key = key_material.to_database_key()?;
            let xml_bytes =
                Database::get_xml(&mut Cursor::new(raw_bytes), xml_key).map_err(map_open_error)?;
            let parsed_refs = std::str::from_utf8(&xml_bytes)
                .map(parse_all_binary_refs)
                .unwrap_or_default();
            let active_vec: Vec<(Uuid, Vec<(String, String)>)> = parsed_refs
                .active
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            let resolved = resolve_entry_attachments(&database, &active_vec);
            (resolved, parsed_refs)
        } else {
            (
                HashMap::new(),
                crate::kdbx_attachments::VaultBinaryRefs::default(),
            )
        };

        let fingerprint = bytes_fingerprint(raw_bytes);

        Ok(Self {
            database,
            path: None,
            stamp: None,
            fingerprint,
            key: if writable { Some(key_material) } else { None },
            attachments,
            entry_binary_refs,
        })
    }

    /// Root group UUID (`vault.identity`).
    pub fn root_uuid(&self) -> Uuid {
        self.database.root.uuid
    }

    /// Lowercase SHA-256 hex fingerprint of the opened/last-saved `.kdbx` file.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Human-readable KDBX format version string (e.g. `"KDBX4.0"`).
    pub fn version_string(&self) -> String {
        self.database.config.version.to_string()
    }

    /// Returns `true` if opened writable AND database format is KDBX 4.
    pub fn is_writable(&self) -> bool {
        self.key.is_some()
            && matches!(
                self.database.config.version,
                keepass::config::DatabaseVersion::KDB4(_)
            )
    }

    /// Path of the backed database file, if opened from or saved to disk.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Enable or disable the Recycle Bin flag in `Meta/RecycleBinEnabled`.
    pub fn set_recycle_bin_enabled(&mut self, enabled: bool) -> VaultResult<()> {
        self.ensure_writable()?;
        self.database.meta.recyclebin_enabled = Some(enabled);
        self.database.meta.recyclebin_changed = Some(Times::now());
        Ok(())
    }

    /// Build a complete, secret-free owner snapshot of all active groups and entries.
    pub fn owner_snapshot(&self) -> OwnerSnapshot {
        build_owner_snapshot(&self.database, &self.attachments)
    }

    /// Build a minimal discovery catalog of active groups and entries (`discover` parity).
    pub fn discover_catalog(&self) -> VaultCatalog {
        let snap = self.owner_snapshot();
        VaultCatalog {
            groups: snap
                .groups
                .into_iter()
                .map(|g| CatalogGroup {
                    id: g.id,
                    name: g.name,
                    parent: g.parent,
                })
                .collect(),
            entries: snap
                .entries
                .into_iter()
                .map(|e| CatalogEntry {
                    id: e.id,
                    title: e.title,
                    group: e.group_id,
                })
                .collect(),
        }
    }

    /// Return minimal scoped entry listings (`entry_listing` parity).
    pub fn scoped_entries(&self, entry_ids: &[Uuid]) -> Vec<ScopedEntryListing> {
        let wanted: HashSet<Uuid> = entry_ids.iter().copied().collect();
        let recycle_id = recycle_bin_uuid(&self.database);
        let mut out = Vec::new();
        walk_active_entries(
            &self.database.root,
            recycle_id,
            &[],
            &mut |entry, _parent_id, group_path| {
                if wanted.contains(&entry.uuid) {
                    out.push(ScopedEntryListing {
                        id: entry.uuid,
                        title: entry.get_title().unwrap_or("").to_string(),
                        group_path: group_path.to_vec(),
                    });
                }
            },
        );
        out
    }

    /// Explicit secret-scoped password retrieval returning `Zeroizing<String>`.
    ///
    /// Rejects missing or recycled entries.
    pub fn entry_password(&self, entry_id: Uuid) -> VaultResult<Zeroizing<String>> {
        let (entry, _) = self.active_entry(entry_id)?;
        Ok(Zeroizing::new(
            entry.get_password().unwrap_or("").to_owned(),
        ))
    }

    /// Retrieve an active entry's notes.
    pub fn entry_notes(&self, entry_id: Uuid) -> VaultResult<String> {
        let (entry, _) = self.active_entry(entry_id)?;
        Ok(entry.get("Notes").unwrap_or("").to_string())
    }

    /// Return the number of saved history snapshots on an active entry.
    pub fn entry_history_count(&self, entry_id: Uuid) -> VaultResult<usize> {
        let (entry, _) = self.active_entry(entry_id)?;
        Ok(entry
            .history
            .as_ref()
            .map(|h| h.get_entries().len())
            .unwrap_or(0))
    }

    /// Set or update a custom string attribute on an active entry (`protected = true` stores as `Value::Protected`).
    pub fn set_entry_custom_attribute(
        &mut self,
        entry_id: Uuid,
        name: &str,
        value: &str,
        protected: bool,
    ) -> VaultResult<()> {
        self.ensure_writable()?;
        if name.is_empty()
            || name.len() > 64
            || matches!(name, "Title" | "UserName" | "Password" | "URL" | "Notes")
        {
            return Err(VaultError::InvalidInput(
                "Invalid custom attribute name.".to_string(),
            ));
        }
        validate_xml_text(name, true, 64)?;
        validate_xml_text(value, false, MAX_FIELD_CHARS)?;
        let recycle_id = recycle_bin_uuid(&self.database);
        let (entry, _) = find_active_entry_mut(&mut self.database.root, recycle_id, entry_id)
            .ok_or_else(|| VaultError::NotFound(format!("Entry {entry_id} is unavailable.")))?;
        set_entry_field(entry, name, value, protected);
        entry.times.set_last_modification(Times::now());
        Ok(())
    }

    /// Explicit secret-scoped TOTP seed/URI retrieval returning `Zeroizing<String>`.
    pub fn entry_totp_secret(
        &self,
        entry_id: Uuid,
    ) -> VaultResult<(Zeroizing<String>, Option<TotpSettings>)> {
        let (entry, _) = self.active_entry(entry_id)?;
        if let Some(raw_otp) = entry.get("otp").filter(|s| !s.trim().is_empty()) {
            let settings = parse_totp_settings_from_uri_or_default(raw_otp, None);
            return Ok((Zeroizing::new(raw_otp.to_owned()), Some(settings)));
        }
        if let Some(seed) = entry.get("TOTP Seed").filter(|s| !s.trim().is_empty()) {
            let raw_settings = entry.get("TOTP Settings").map(str::to_owned);
            let settings = parse_totp_settings_from_uri_or_default(seed, raw_settings.as_deref());
            return Ok((Zeroizing::new(seed.to_owned()), Some(settings)));
        }
        Err(VaultError::NotFound(
            "Entry has no TOTP secret.".to_string(),
        ))
    }

    /// Explicit secret-scoped custom string attribute retrieval (forbids reserved TOTP keys).
    pub fn entry_custom_attribute(
        &self,
        entry_id: Uuid,
        name: &str,
    ) -> VaultResult<Zeroizing<String>> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            || RESERVED_TOTP_ATTRS.contains(&name)
            || matches!(name, "Title" | "UserName" | "Password" | "URL" | "Notes")
        {
            return Err(VaultError::InvalidInput(
                "Invalid custom attribute name.".to_string(),
            ));
        }
        let (entry, _) = self.active_entry(entry_id)?;
        let val = entry
            .get(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| VaultError::NotFound(format!("Missing custom attribute: {name}")))?;
        Ok(Zeroizing::new(val.to_owned()))
    }

    /// Explicit secret-scoped binary attachment content retrieval.
    pub fn entry_attachment(&self, entry_id: Uuid, name: &str) -> VaultResult<Zeroizing<Vec<u8>>> {
        let _ = self.active_entry(entry_id)?;
        if name.is_empty() {
            return Err(VaultError::InvalidInput(
                "Attachment name cannot be empty.".to_string(),
            ));
        }
        let list = self
            .attachments
            .get(&entry_id)
            .ok_or_else(|| VaultError::NotFound("Attachment not found.".to_string()))?;
        let found = list
            .iter()
            .find(|att| att.name == name)
            .ok_or_else(|| VaultError::NotFound("Attachment not found.".to_string()))?;
        Ok(Zeroizing::new(found.data.as_slice().to_vec()))
    }

    /// Extract SSH credentials (`username`, `password`, optional `private_key`, optional `sudo_password`)
    /// matching Linux `vault_worker.py::ssh_credentials_payload`.
    pub fn ssh_credentials(
        &self,
        entry_id: Uuid,
        sudo_entry_id: Option<Uuid>,
        attachment_name: Option<&str>,
    ) -> VaultResult<SshCredentials> {
        let (entry, _) = self.active_entry(entry_id)?;
        let username = entry.get_username().unwrap_or("").to_string();
        let mut password = Zeroizing::new(entry.get_password().unwrap_or("").to_owned());
        let mut private_key: Option<SecretText> = None;

        let entry_atts = self
            .attachments
            .get(&entry_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if let Some(att_name) = attachment_name {
            if att_name.is_empty() {
                return Err(VaultError::NotFound("Invalid attachment name.".to_string()));
            }
            for att in entry_atts {
                if att.name == att_name {
                    if let Some(pk) = decode_private_key_bytes(att.data.as_slice()) {
                        private_key = Some(SecretText::from_zeroizing(pk));
                        break;
                    }
                }
            }
            if private_key.is_none() {
                return Err(VaultError::NotFound(
                    "Requested SSH key attachment is unavailable.".to_string(),
                ));
            }
        } else {
            for att in entry_atts {
                if let Some(pk) = decode_private_key_bytes(att.data.as_slice()) {
                    private_key = Some(SecretText::from_zeroizing(pk));
                    break;
                }
            }
            if private_key.is_none() {
                if let Some(prop_key) = entry.get("ssh_private_key") {
                    if looks_like_private_key(prop_key) {
                        private_key = Some(SecretText::new(prop_key));
                    }
                }
                if private_key.is_none() && looks_like_private_key(&password) {
                    let key_val = std::mem::replace(
                        &mut password,
                        Zeroizing::new(entry.get("ssh_passphrase").unwrap_or("").to_owned()),
                    );
                    private_key = Some(SecretText::from_zeroizing(key_val));
                }
            }
        }

        let sudo_password = match sudo_entry_id {
            Some(sid) => {
                let (sudo_entry, _) = self.active_entry(sid)?;
                Some(SecretText::new(sudo_entry.get_password().unwrap_or("")))
            }
            None => None,
        };

        Ok(SshCredentials {
            username,
            password: SecretText::from_zeroizing(password),
            private_key,
            sudo_password,
        })
    }

    /// Create a new group under `parent_id` (or root group when `None`).
    pub fn create_group(&mut self, parent_id: Option<Uuid>, name: &str) -> VaultResult<Uuid> {
        self.ensure_writable()?;
        create_group_in_db(&mut self.database, parent_id, name)
    }

    /// Rename an active non-root group.
    pub fn rename_group(&mut self, group_id: Uuid, new_name: &str) -> VaultResult<()> {
        self.ensure_writable()?;
        rename_group_in_db(&mut self.database, group_id, new_name)
    }

    /// Move an active non-root group under `new_parent_id` (or root when `None`), rejecting cycles.
    pub fn move_group(&mut self, group_id: Uuid, new_parent_id: Option<Uuid>) -> VaultResult<()> {
        self.ensure_writable()?;
        move_group_in_db(&mut self.database, group_id, new_parent_id)
    }

    /// Move an active non-root group to the Recycle Bin (`Meta/RecycleBinEnabled == True` required).
    pub fn recycle_group(&mut self, group_id: Uuid) -> VaultResult<()> {
        self.ensure_writable()?;
        recycle_group_in_db(&mut self.database, group_id)
    }

    /// Create a new entry inside `parent_id`.
    pub fn create_entry(&mut self, parent_id: Uuid, input: CreateEntryInput) -> VaultResult<Uuid> {
        self.ensure_writable()?;
        create_entry_in_db(&mut self.database, parent_id, input)
    }

    /// Update fields/password on an active entry, saving pre-edit state to entry history if modified.
    pub fn update_entry(&mut self, entry_id: Uuid, input: UpdateEntryInput) -> VaultResult<()> {
        self.ensure_writable()?;
        update_entry_in_db(
            &mut self.database,
            entry_id,
            input,
            Some(&mut self.entry_binary_refs),
        )
        .map(|_| ())
    }

    /// Move an active entry into `new_parent_id` (`allow_root = true` for owner; `false` enforces `ChooseEntryGroup`).
    pub fn move_entry(&mut self, entry_id: Uuid, new_parent_id: Uuid) -> VaultResult<()> {
        self.ensure_writable()?;
        move_entry_in_db(&mut self.database, entry_id, new_parent_id, true)
    }

    /// Move an active entry into the Recycle Bin (`Meta/RecycleBinEnabled == True` required).
    pub fn recycle_entry(&mut self, entry_id: Uuid) -> VaultResult<()> {
        self.ensure_writable()?;
        recycle_entry_in_db(&mut self.database, entry_id)
    }

    /// Replace an active entry's password, preserving the previous version in history.
    pub fn replace_password(
        &mut self,
        entry_id: Uuid,
        new_password: Zeroizing<String>,
    ) -> VaultResult<()> {
        self.ensure_writable()?;
        update_entry_in_db(
            &mut self.database,
            entry_id,
            UpdateEntryInput {
                password: Some(new_password),
                ..Default::default()
            },
            Some(&mut self.entry_binary_refs),
        )
        .map(|_| ())
    }

    /// Generate a cryptographically random URL-safe password matching Linux `token_urlsafe(byte_len)`.
    pub fn generate_password(byte_len: usize) -> Zeroizing<String> {
        let len = byte_len.clamp(16, 128);
        let mut raw = Zeroizing::new(vec![0u8; len]);
        OsRng.fill_bytes(&mut raw);
        Zeroizing::new(URL_SAFE_NO_PAD.encode(&*raw))
    }

    /// Apply a structured edit directly in memory (does not save to disk until [`Self::save`] is called).
    pub fn apply_edit_in_memory(
        &mut self,
        spec: &VaultEditSpec,
        is_agent: bool,
    ) -> VaultResult<(Uuid, bool)> {
        self.ensure_writable()?;
        apply_edit_to_db(
            &mut self.database,
            spec,
            is_agent,
            Some(&mut self.entry_binary_refs),
        )
    }

    /// Stage an edit on a cloned candidate database, serialize encrypted KDBX4 to a temp file
    /// in the same directory, flush + `sync_all`, and return a [`StagedEdit`] ready for
    /// two-phase `commit` or `abort`.
    pub fn stage_edit(&self, spec: &VaultEditSpec, is_agent: bool) -> VaultResult<StagedEdit> {
        self.ensure_writable()?;
        let target_path = self.path.as_ref().ok_or(VaultError::ReadOnly)?.clone();
        let expected_stamp = self.stamp.as_ref().ok_or(VaultError::ReadOnly)?.clone();

        let disk_meta = fs::symlink_metadata(&target_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                VaultError::VaultChanged
            } else {
                VaultError::Io(err)
            }
        })?;
        if disk_meta.file_type().is_symlink() || !disk_meta.is_file() {
            return Err(VaultError::VaultChanged);
        }
        if FileStamp::from_metadata(&disk_meta) != expected_stamp {
            return Err(VaultError::VaultChanged);
        }
        if disk_meta.permissions().readonly() {
            return Err(VaultError::ReadOnly);
        }

        let mut candidate_db = self.database.clone();
        let mut candidate_binary_refs = self.entry_binary_refs.clone();
        let (edited_id, credential_rotated) = apply_edit_to_db(
            &mut candidate_db,
            spec,
            is_agent,
            Some(&mut candidate_binary_refs),
        )?;
        prune_binary_refs_for_db(&candidate_db, &mut candidate_binary_refs);
        let snapshot = build_owner_snapshot(&candidate_db, &self.attachments);
        let snap_bytes = serde_json::to_vec(&snapshot)
            .map_err(|err| VaultError::FormatOrCrypto(err.to_string()))?;
        if snap_bytes.len() > RESPONSE_LIMIT {
            return Err(VaultError::TooLarge);
        }

        let key_material = self.key.as_ref().ok_or(VaultError::ReadOnly)?;
        let encrypted = serialize_kdbx4_with_attachments(
            &candidate_db,
            key_material,
            &candidate_binary_refs,
            &self.attachments,
        )?;

        let new_fingerprint = bytes_fingerprint(&encrypted);

        let parent_dir = target_path
            .parent()
            .ok_or_else(|| VaultError::SaveFailed("Missing parent directory.".to_string()))?;
        let mut staged = TempFileBuilder::new()
            .prefix(".keeper-")
            .suffix(".tmp")
            .tempfile_in(parent_dir)?;
        staged.as_file_mut().write_all(&encrypted)?;
        staged.as_file_mut().flush()?;
        staged.as_file_mut().sync_all()?;

        Ok(StagedEdit {
            candidate_db,
            candidate_binary_refs,
            staged_file: Some(staged),
            target_path,
            expected_stamp,
            preserve_permissions: disk_meta.permissions(),
            new_fingerprint,
            snapshot,
            edited_id,
            credential_rotated,
        })
    }

    /// Encrypt the current database to an in-memory KDBX 4 byte vector, preserving all
    /// KDBX4 header attachments and `<Entry><Binary>` references with fail-closed verification.
    pub fn save_to_vec(&self) -> VaultResult<Vec<u8>> {
        self.ensure_writable()?;
        let key_material = self.key.as_ref().ok_or(VaultError::ReadOnly)?;
        let mut pruned_refs = self.entry_binary_refs.clone();
        prune_binary_refs_for_db(&self.database, &mut pruned_refs);
        let encrypted = serialize_kdbx4_with_attachments(
            &self.database,
            key_material,
            &pruned_refs,
            &self.attachments,
        )?;
        Ok(encrypted.to_vec())
    }

    /// Atomically save the database back to its existing file on disk (checking `FileStamp` first)
    /// and return the new SHA-256 hex fingerprint.
    pub fn save(&mut self) -> VaultResult<String> {
        self.ensure_writable()?;
        let target_path = self.path.as_ref().ok_or(VaultError::ReadOnly)?.clone();
        let expected_stamp = self.stamp.as_ref().ok_or(VaultError::ReadOnly)?.clone();

        let disk_meta = fs::symlink_metadata(&target_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                VaultError::VaultChanged
            } else {
                VaultError::Io(err)
            }
        })?;
        if disk_meta.file_type().is_symlink() || !disk_meta.is_file() {
            return Err(VaultError::VaultChanged);
        }
        if FileStamp::from_metadata(&disk_meta) != expected_stamp {
            return Err(VaultError::VaultChanged);
        }
        if disk_meta.permissions().readonly() {
            return Err(VaultError::ReadOnly);
        }

        let mut pruned_refs = self.entry_binary_refs.clone();
        prune_binary_refs_for_db(&self.database, &mut pruned_refs);
        let key_material = self.key.as_ref().ok_or(VaultError::ReadOnly)?;
        let encrypted = serialize_kdbx4_with_attachments(
            &self.database,
            key_material,
            &pruned_refs,
            &self.attachments,
        )?;
        let new_fingerprint = bytes_fingerprint(&encrypted);

        let parent_dir = target_path
            .parent()
            .ok_or_else(|| VaultError::SaveFailed("Missing parent directory.".to_string()))?;
        let mut staged = TempFileBuilder::new()
            .prefix(".keeper-")
            .suffix(".tmp")
            .tempfile_in(parent_dir)?;
        staged.as_file_mut().write_all(&encrypted)?;
        staged.as_file_mut().flush()?;
        staged.as_file_mut().sync_all()?;

        let live_stamp = FileStamp::from_path(&target_path)?;
        if live_stamp != expected_stamp {
            return Err(VaultError::VaultChanged);
        }

        let _ = publish_temp_file(staged, &target_path, Some(disk_meta.permissions()))?;
        self.entry_binary_refs = pruned_refs;
        self.stamp = Some(FileStamp::from_path(&target_path)?);
        self.fingerprint = new_fingerprint.clone();
        Ok(new_fingerprint)
    }

    /// Atomically write this database to a new file path and bind `self` to that path.
    pub fn save_to_new_file(&mut self, path: impl AsRef<Path>) -> VaultResult<String> {
        self.ensure_writable()?;
        let target_path = path.as_ref().to_path_buf();
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.file_type().is_symlink() {
                return Err(VaultError::InvalidInput(
                    "Refusing to write to a symlink.".to_string(),
                ));
            }
            if meta.is_file() && meta.permissions().readonly() {
                return Err(VaultError::ReadOnly);
            }
        }
        let parent_dir = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let mut pruned_refs = self.entry_binary_refs.clone();
        prune_binary_refs_for_db(&self.database, &mut pruned_refs);
        let key_material = self.key.as_ref().ok_or(VaultError::ReadOnly)?;
        let encrypted = serialize_kdbx4_with_attachments(
            &self.database,
            key_material,
            &pruned_refs,
            &self.attachments,
        )?;
        let new_fingerprint = bytes_fingerprint(&encrypted);

        let mut staged = TempFileBuilder::new()
            .prefix(".keeper-")
            .suffix(".tmp")
            .tempfile_in(parent_dir)?;
        staged.as_file_mut().write_all(&encrypted)?;
        staged.as_file_mut().flush()?;
        staged.as_file_mut().sync_all()?;

        let _ = publish_temp_file(staged, &target_path, None)?;
        #[cfg(windows)]
        windows_restrict_file_to_owner(&target_path)?;
        self.entry_binary_refs = pruned_refs;
        self.stamp = Some(FileStamp::from_path(&target_path)?);
        self.path = Some(target_path);
        self.fingerprint = new_fingerprint.clone();
        Ok(new_fingerprint)
    }

    /// Lock the vault and zeroize all in-memory key material, attachments, and entries.
    pub fn lock(&mut self) {
        self.clear_memory();
    }

    fn clear_memory(&mut self) {
        self.key = None;
        self.attachments.clear();
        self.entry_binary_refs = crate::kdbx_attachments::VaultBinaryRefs::default();
        clear_group_secrets(&mut self.database.root);
        self.database.header_attachments.clear();
        self.database.meta.binaries.binaries.clear();
    }

    fn ensure_writable(&self) -> VaultResult<()> {
        if !matches!(
            self.database.config.version,
            keepass::config::DatabaseVersion::KDB4(_)
        ) {
            return Err(VaultError::UnsupportedVersion(self.version_string()));
        }
        if self.key.is_none() {
            return Err(VaultError::ReadOnly);
        }
        Ok(())
    }

    fn active_entry(&self, entry_id: Uuid) -> VaultResult<(&Entry, Vec<String>)> {
        let recycle_id = recycle_bin_uuid(&self.database);
        find_active_entry(&self.database.root, recycle_id, entry_id)
            .map(|(e, _parent, path)| (e, path))
            .ok_or_else(|| VaultError::NotFound(format!("Entry {entry_id} is unavailable.")))
    }
}

fn clear_group_secrets(group: &mut Group) {
    for entry in &mut group.entries {
        entry.fields.clear();
        entry.history = None;
        entry.custom_data.items.clear();
    }
    group.entries.clear();
    for child in &mut group.groups {
        clear_group_secrets(child);
    }
    group.groups.clear();
}

fn read_regular_file_checked(
    path: &Path,
    label: &str,
) -> VaultResult<(Zeroizing<Vec<u8>>, FileStamp)> {
    let link_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            VaultError::MissingFile(label.to_string())
        } else {
            VaultError::Io(err)
        }
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(VaultError::MissingFile(label.to_string()));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x20000); // O_NOFOLLOW
    }
    let mut file = options.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            VaultError::MissingFile(label.to_string())
        } else {
            VaultError::Io(err)
        }
    })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(VaultError::MissingFile(label.to_string()));
    }
    let stamp = FileStamp::from_metadata(&meta);
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.read_to_end(&mut buf)?;
    Ok((buf, stamp))
}

fn map_open_error(err: keepass::error::DatabaseOpenError) -> VaultError {
    use keepass::error::{DatabaseKeyError, DatabaseOpenError};
    match err {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)
        | DatabaseOpenError::Key(DatabaseKeyError::InvalidKeyFile) => {
            VaultError::InvalidCredentials
        }
        DatabaseOpenError::Key(other) => VaultError::FormatOrCrypto(other.to_string()),
        DatabaseOpenError::UnsupportedVersion => {
            VaultError::UnsupportedVersion("Unsupported database version".to_string())
        }
        DatabaseOpenError::Io(io_err) => VaultError::Io(io_err),
        DatabaseOpenError::DatabaseIntegrity(int_err) => {
            VaultError::FormatOrCrypto(int_err.to_string())
        }
    }
}

fn verify_unique_uuids(db: &Database) -> VaultResult<()> {
    let mut seen_groups = HashSet::new();
    let mut seen_entries = HashSet::new();

    fn walk(
        group: &Group,
        seen_groups: &mut HashSet<Uuid>,
        seen_entries: &mut HashSet<Uuid>,
    ) -> VaultResult<()> {
        if !seen_groups.insert(group.uuid) {
            return Err(VaultError::DuplicateUuid {
                kind: "group",
                uuid: group.uuid,
            });
        }
        for entry in &group.entries {
            if !seen_entries.insert(entry.uuid) {
                return Err(VaultError::DuplicateUuid {
                    kind: "entry",
                    uuid: entry.uuid,
                });
            }
        }
        for child in &group.groups {
            walk(child, seen_groups, seen_entries)?;
        }
        Ok(())
    }

    walk(&db.root, &mut seen_groups, &mut seen_entries)
}

fn recycle_bin_uuid(db: &Database) -> Option<Uuid> {
    db.meta.recyclebin_uuid.filter(|u| !u.is_nil())
}

fn build_owner_snapshot(
    db: &Database,
    attachments: &HashMap<Uuid, Vec<EntryAttachment>>,
) -> OwnerSnapshot {
    let recycle_id = recycle_bin_uuid(db);
    let mut groups = Vec::new();
    let mut entries = Vec::new();

    fn walk_groups(
        group: &Group,
        parent: Option<Uuid>,
        path_from_root: &[String],
        recycle_id: Option<Uuid>,
        attachments: &HashMap<Uuid, Vec<EntryAttachment>>,
        groups_out: &mut Vec<GroupSnapshot>,
        entries_out: &mut Vec<EntrySnapshot>,
    ) {
        if recycle_id == Some(group.uuid) {
            return;
        }
        let mut children_ids = Vec::new();
        for child in &group.groups {
            if recycle_id != Some(child.uuid) {
                children_ids.push(child.uuid);
            }
        }
        let entry_ids: Vec<Uuid> = group.entries.iter().map(|e| e.uuid).collect();
        groups_out.push(GroupSnapshot {
            id: group.uuid,
            name: group.name.clone(),
            parent,
            notes: group.notes.clone(),
            children: children_ids,
            entry_ids,
        });

        for entry in &group.entries {
            entries_out.push(project_entry(
                entry,
                group.uuid,
                path_from_root,
                attachments.get(&entry.uuid),
            ));
        }

        for child in &group.groups {
            if recycle_id == Some(child.uuid) {
                continue;
            }
            let mut child_path = path_from_root.to_vec();
            child_path.push(child.name.clone());
            walk_groups(
                child,
                Some(group.uuid),
                &child_path,
                recycle_id,
                attachments,
                groups_out,
                entries_out,
            );
        }
    }

    walk_groups(
        &db.root,
        None,
        &[],
        recycle_id,
        attachments,
        &mut groups,
        &mut entries,
    );

    let recycle_path = recycle_id
        .and_then(|rid| find_group_name_path(&db.root, rid))
        .unwrap_or_else(|| vec![db.root.name.clone(), "Recycle Bin".to_string()]);

    OwnerSnapshot {
        root_group_id: db.root.uuid,
        groups,
        entries,
        recycle_bin: RecycleBinInfo {
            enabled: db.meta.recyclebin_enabled == Some(true),
            uuid: recycle_id,
            path: recycle_path,
        },
    }
}

fn find_group_name_path(root: &Group, target: Uuid) -> Option<Vec<String>> {
    if root.uuid == target {
        return Some(vec![root.name.clone()]);
    }
    for child in &root.groups {
        if let Some(mut path) = find_group_name_path(child, target) {
            let mut full = Vec::with_capacity(path.len() + 1);
            full.push(root.name.clone());
            full.append(&mut path);
            return Some(full);
        }
    }
    None
}

fn project_entry(
    entry: &Entry,
    group_id: Uuid,
    group_path: &[String],
    attachments: Option<&Vec<EntryAttachment>>,
) -> EntrySnapshot {
    let (has_totp, totp_settings) = extract_totp_info(entry);

    let mut custom_attribute_keys: Vec<String> = entry
        .fields
        .keys()
        .filter(|k| !RESERVED_ENTRY_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    custom_attribute_keys.sort();

    let mut att_meta: Vec<AttachmentMeta> = attachments
        .map(|list| {
            list.iter()
                .map(|att| AttachmentMeta {
                    name: att.name.clone(),
                    size: att.data.len(),
                })
                .collect()
        })
        .unwrap_or_default();
    att_meta.sort_by(|a, b| a.name.cmp(&b.name));

    EntrySnapshot {
        id: entry.uuid,
        group_id,
        group_path: group_path.to_vec(),
        title: entry.get_title().unwrap_or("").to_string(),
        username: entry.get_username().unwrap_or("").to_string(),
        url: entry.get_url().unwrap_or("").to_string(),
        notes: entry.get("Notes").unwrap_or("").to_string(),
        has_totp,
        totp_settings,
        custom_attribute_keys,
        attachments: att_meta,
        created: entry
            .times
            .get_creation()
            .map(|dt| dt.and_utc().timestamp()),
        modified: entry
            .times
            .get_last_modification()
            .map(|dt| dt.and_utc().timestamp()),
        last_accessed: entry
            .times
            .get_last_access()
            .map(|dt| dt.and_utc().timestamp()),
        expires_at: entry.times.get_expiry().map(|dt| dt.and_utc().timestamp()),
        expires: entry.times.expires,
    }
}

fn extract_totp_info(entry: &Entry) -> (bool, Option<TotpSettings>) {
    if let Some(otp) = entry.get("otp").filter(|s| !s.trim().is_empty()) {
        return (
            true,
            Some(parse_totp_settings_from_uri_or_default(otp, None)),
        );
    }
    if let Some(seed) = entry.get("TOTP Seed").filter(|s| !s.trim().is_empty()) {
        let raw_settings = entry
            .get("TOTP Settings")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        return (
            true,
            Some(parse_totp_settings_from_uri_or_default(seed, raw_settings)),
        );
    }
    (false, None)
}

fn parse_totp_settings_from_uri_or_default(
    raw_value: &str,
    raw_settings: Option<&str>,
) -> TotpSettings {
    let trimmed = raw_value.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
            .unwrap_or("");
        let mut digits = 6u32;
        let mut period = 30u32;
        let mut algorithm = "SHA1".to_string();
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "digits" => {
                    if let Ok(d) = v.trim().parse::<u32>() {
                        if (6..=10).contains(&d) {
                            digits = d;
                        }
                    }
                }
                "period" => {
                    if let Ok(p) = v.trim().parse::<u32>() {
                        if (1..=300).contains(&p) {
                            period = p;
                        }
                    }
                }
                "algorithm" => {
                    let upper = v.trim().to_ascii_uppercase();
                    if matches!(upper.as_str(), "SHA1" | "SHA256" | "SHA512") {
                        algorithm = upper;
                    }
                }
                _ => {}
            }
        }
        return TotpSettings {
            digits,
            period,
            algorithm,
            raw_settings: raw_settings.map(str::to_owned),
        };
    }
    if let Some(settings) = raw_settings {
        let parts: Vec<&str> = settings.split(';').collect();
        if parts.len() == 2 {
            if let (Ok(p), Ok(d)) = (
                parts[0].trim().parse::<u32>(),
                parts[1].trim().parse::<u32>(),
            ) {
                if (1..=300).contains(&p) && (6..=10).contains(&d) {
                    return TotpSettings {
                        digits: d,
                        period: p,
                        algorithm: "SHA1".to_string(),
                        raw_settings: Some(settings.to_string()),
                    };
                }
            }
        }
    }
    TotpSettings {
        digits: 6,
        period: 30,
        algorithm: "SHA1".to_string(),
        raw_settings: raw_settings.map(str::to_owned),
    }
}

fn looks_like_private_key(text: &str) -> bool {
    text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----")
}

fn decode_private_key_bytes(raw: &[u8]) -> Option<Zeroizing<String>> {
    let text = std::str::from_utf8(raw).ok()?;
    if looks_like_private_key(text) {
        Some(Zeroizing::new(text.to_owned()))
    } else {
        None
    }
}

/// Extract `<Entry><UUID>...<Binary><Key>name</Key><Value Ref="id"/></Binary>` from raw KDBX XML
/// and resolve binary payloads against `db.header_attachments` (KDBX4) or `db.meta.binaries` (KDBX3).
fn extract_entry_attachments(
    db: &Database,
    xml_bytes: &[u8],
) -> HashMap<Uuid, Vec<EntryAttachment>> {
    let Ok(xml) = std::str::from_utf8(xml_bytes) else {
        return HashMap::new();
    };
    let parsed_refs = parse_entry_binary_refs(xml);
    resolve_entry_attachments(db, &parsed_refs)
}

fn resolve_entry_attachments(
    db: &Database,
    parsed_refs: &[(Uuid, Vec<(String, String)>)],
) -> HashMap<Uuid, Vec<EntryAttachment>> {
    let mut map: HashMap<Uuid, Vec<EntryAttachment>> = HashMap::new();
    for (entry_uuid, refs) in parsed_refs {
        let mut resolved = Vec::new();
        for (name, ref_id) in refs {
            let bytes_opt = if let Ok(idx) = ref_id.parse::<usize>() {
                db.header_attachments
                    .get(idx)
                    .map(|att| att.content.as_slice())
                    .or_else(|| {
                        db.meta
                            .binaries
                            .binaries
                            .iter()
                            .find(|b| b.identifier.as_deref() == Some(ref_id.as_str()))
                            .map(|b| b.content.as_slice())
                    })
            } else {
                db.meta
                    .binaries
                    .binaries
                    .iter()
                    .find(|b| b.identifier.as_deref() == Some(ref_id.as_str()))
                    .map(|b| b.content.as_slice())
            };
            if let Some(bytes) = bytes_opt {
                resolved.push(EntryAttachment {
                    name: name.clone(),
                    data: SecretBytes::new(bytes.to_vec()),
                });
            }
        }
        if !resolved.is_empty() {
            map.insert(*entry_uuid, resolved);
        }
    }
    map
}

/// Formats a `NaiveDateTime` identically to `keepass` 0.8.21's KDBX4 XML `<LastModificationTime>`
/// encoding (base64 of little-endian `i64` seconds since `0001-01-01T00:00:00Z`).
fn format_kdbx4_timestamp(timestamp: &chrono::NaiveDateTime) -> String {
    // 0001-01-01T00:00:00Z expressed as Unix seconds.
    const KDBX_EPOCH_UNIX_SECS: i64 = -62_135_596_800;
    let secs = timestamp.and_utc().timestamp() - KDBX_EPOCH_UNIX_SECS;
    base64::engine::general_purpose::STANDARD.encode(secs.to_le_bytes())
}

/// Returns the KDBX4 XML `<LastModificationTime>` key for an entry snapshot, matching
/// `parse_all_binary_refs` and `inject_entry_binary_refs_xml`.
fn entry_last_mod_key(entry: &Entry) -> String {
    entry
        .times
        .get_last_modification()
        .map(format_kdbx4_timestamp)
        .unwrap_or_default()
}

fn collect_all_entry_uuids(group: &Group, out: &mut HashSet<Uuid>) {
    for entry in &group.entries {
        out.insert(entry.uuid);
    }
    for child in &group.groups {
        collect_all_entry_uuids(child, out);
    }
}

fn collect_all_history_snapshots(group: &Group, out: &mut HashSet<(Uuid, String)>) {
    for entry in &group.entries {
        if let Some(ref history) = entry.history {
            for hist_entry in history.get_entries() {
                out.insert((hist_entry.uuid, entry_last_mod_key(hist_entry)));
            }
        }
    }
    for child in &group.groups {
        collect_all_history_snapshots(child, out);
    }
}

fn prune_binary_refs_for_db(db: &Database, refs: &mut crate::kdbx_attachments::VaultBinaryRefs) {
    let mut present_entries = HashSet::new();
    collect_all_entry_uuids(&db.root, &mut present_entries);
    refs.active
        .retain(|entry_id, _| present_entries.contains(entry_id));

    let mut present_history = HashSet::new();
    collect_all_history_snapshots(&db.root, &mut present_history);
    refs.history.retain(|key, _| present_history.contains(key));
}

/// Serializes `db` to KDBX4, re-injecting both active and `<History>` `<Entry><Binary>`
/// references that `keepass` 0.8.21 drops, and runs a fail-closed round-trip verification guard
/// whenever any attachment is present.
fn serialize_kdbx4_with_attachments(
    db: &Database,
    key_material: &VaultKeyMaterial,
    entry_binary_refs: &crate::kdbx_attachments::VaultBinaryRefs,
    expected_attachments: &HashMap<Uuid, Vec<EntryAttachment>>,
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let db_key = key_material.to_database_key()?;
    let mut raw_encrypted = Zeroizing::new(Vec::new());
    db.save(&mut *raw_encrypted, db_key)
        .map_err(|err| VaultError::SaveFailed(err.to_string()))?;

    let final_encrypted = if !entry_binary_refs.is_empty() {
        crate::kdbx_attachments::inject_binary_refs_into_kdbx4(
            &raw_encrypted,
            key_material.password.as_deref().map(String::as_str),
            key_material.keyfile_bytes.as_deref().map(Vec::as_slice),
            entry_binary_refs,
        )?
    } else {
        raw_encrypted
    };

    if !expected_attachments.is_empty()
        || !entry_binary_refs.is_empty()
        || !db.header_attachments.is_empty()
    {
        verify_saved_attachments(
            &final_encrypted,
            db,
            key_material,
            entry_binary_refs,
            expected_attachments,
        )?;
    }

    Ok(final_encrypted)
}

/// Fail-closed safety guard: re-parses freshly-saved KDBX4 bytes and refuses to commit/save if
/// any previously-present header attachment, active entry `<Binary>`, or `<History>` entry
/// `<Binary>` reference would be lost or altered.
fn verify_saved_attachments(
    saved_bytes: &[u8],
    expected_db: &Database,
    key_material: &VaultKeyMaterial,
    expected_binary_refs: &crate::kdbx_attachments::VaultBinaryRefs,
    expected_attachments: &HashMap<Uuid, Vec<EntryAttachment>>,
) -> VaultResult<()> {
    let parse_key = key_material.to_database_key()?;
    let reparsed_db = Database::parse(saved_bytes, parse_key).map_err(|err| {
        VaultError::SaveFailed(format!(
            "Attachment safety verification failed to re-parse saved vault: {err}"
        ))
    })?;

    if reparsed_db.header_attachments.len() != expected_db.header_attachments.len() {
        return Err(VaultError::SaveFailed(
            "Refusing to commit save: KDBX4 header attachment count changed.".to_string(),
        ));
    }
    for (idx, (expected_att, actual_att)) in expected_db
        .header_attachments
        .iter()
        .zip(reparsed_db.header_attachments.iter())
        .enumerate()
    {
        if expected_att.flags != actual_att.flags || expected_att.content != actual_att.content {
            return Err(VaultError::SaveFailed(format!(
                "Refusing to commit save: KDBX4 header attachment {idx} integrity mismatch."
            )));
        }
    }

    if expected_attachments.is_empty() && expected_binary_refs.history.is_empty() {
        return Ok(());
    }

    let xml_key = key_material.to_database_key()?;
    let xml_bytes = Database::get_xml(&mut Cursor::new(saved_bytes), xml_key).map_err(|err| {
        VaultError::SaveFailed(format!(
            "Attachment safety verification failed to read saved XML: {err}"
        ))
    })?;
    let reparsed_attachments = extract_entry_attachments(&reparsed_db, &xml_bytes);
    let reparsed_all_refs = std::str::from_utf8(&xml_bytes)
        .map(parse_all_binary_refs)
        .unwrap_or_default();

    let mut present_entries = HashSet::new();
    collect_all_entry_uuids(&expected_db.root, &mut present_entries);
    let mut present_history = HashSet::new();
    collect_all_history_snapshots(&expected_db.root, &mut present_history);

    for (entry_id, expected_list) in expected_attachments {
        if !present_entries.contains(entry_id) {
            continue;
        }
        let actual_list = reparsed_attachments.get(entry_id).ok_or_else(|| {
            VaultError::SaveFailed(format!(
                "Refusing to commit save: entry {entry_id} would lose its binary attachments."
            ))
        })?;
        if actual_list.len() < expected_list.len() {
            return Err(VaultError::SaveFailed(format!(
                "Refusing to commit save: entry {entry_id} would lose one or more binary attachments."
            )));
        }
        for exp in expected_list {
            let matched = actual_list
                .iter()
                .any(|act| act.name == exp.name && act.data.as_slice() == exp.data.as_slice());
            if !matched {
                return Err(VaultError::SaveFailed(format!(
                    "Refusing to commit save: attachment '{}' on entry {entry_id} would be lost or corrupted.",
                    exp.name
                )));
            }
        }
    }

    for ((entry_id, mod_time), expected_hist_refs) in &expected_binary_refs.history {
        if !present_entries.contains(entry_id)
            || !present_history.contains(&(*entry_id, mod_time.clone()))
        {
            continue;
        }
        let actual_hist_refs = reparsed_all_refs
            .history
            .get(&(*entry_id, mod_time.clone()))
            .ok_or_else(|| {
                VaultError::SaveFailed(format!(
                    "Refusing to commit save: historical entry {entry_id} ({mod_time}) would lose its binary attachments."
                ))
            })?;
        for exp_pair in expected_hist_refs {
            if !actual_hist_refs.contains(exp_pair) {
                return Err(VaultError::SaveFailed(format!(
                    "Refusing to commit save: historical attachment '{}' on entry {entry_id} would be lost.",
                    exp_pair.0
                )));
            }
        }
    }

    Ok(())
}

/// Minimal XML tag scanner capturing both active `<Entry>` and `<History><Entry>` `<Binary>`
/// `(Key, Ref)` pairs.
pub(crate) fn parse_all_binary_refs(xml: &str) -> crate::kdbx_attachments::VaultBinaryRefs {
    let mut out = crate::kdbx_attachments::VaultBinaryRefs::default();
    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    let mut stack: Vec<String> = Vec::new();
    let mut history_depth: usize = 0;
    type EntryRefFrame = (Option<Uuid>, Option<String>, Vec<(String, String)>, bool);
    let mut entry_stack: Vec<EntryRefFrame> = Vec::new();
    let mut current_binary_key: Option<String> = None;
    let mut current_binary_ref: Option<String> = None;

    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else {
            break;
        };
        let text = &xml[pos..pos + lt_rel];
        if let Some(top_tag) = stack.last() {
            if top_tag == "UUID" && stack.len() >= 2 && stack[stack.len() - 2] == "Entry" {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
                        if let Ok(uuid) = Uuid::from_slice(&raw) {
                            if let Some(current_entry) = entry_stack.last_mut() {
                                current_entry.0 = Some(uuid);
                            }
                        }
                    }
                }
            } else if top_tag == "LastModificationTime"
                && stack.len() >= 3
                && stack[stack.len() - 2] == "Times"
                && stack[stack.len() - 3] == "Entry"
            {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    if let Some(current_entry) = entry_stack.last_mut() {
                        current_entry.1 = Some(trimmed.to_owned());
                    }
                }
            } else if top_tag == "Key" && stack.len() >= 2 && stack[stack.len() - 2] == "Binary" {
                let decoded = unescape_xml_entities(text);
                if !decoded.is_empty() {
                    current_binary_key = Some(decoded);
                }
            }
        }

        pos += lt_rel;
        if xml[pos..].starts_with("<!--") {
            if let Some(end) = xml[pos + 4..].find("-->") {
                pos += 4 + end + 3;
                continue;
            } else {
                break;
            }
        }
        if xml[pos..].starts_with("<?") {
            if let Some(end) = xml[pos + 2..].find("?>") {
                pos += 2 + end + 2;
                continue;
            } else {
                break;
            }
        }
        if xml[pos..].starts_with("<![CDATA[") {
            if let Some(end) = xml[pos + 9..].find("]]>") {
                pos += 9 + end + 3;
                continue;
            } else {
                break;
            }
        }

        let Some(gt_rel) = xml[pos + 1..].find('>') else {
            break;
        };
        let raw_tag = xml[pos + 1..pos + 1 + gt_rel].trim();
        pos += 1 + gt_rel + 1;

        if raw_tag.is_empty() || raw_tag.starts_with('!') {
            continue;
        }

        if let Some(end_name) = raw_tag.strip_prefix('/') {
            let name = end_name.trim();
            if stack.last().map(String::as_str) == Some(name) {
                stack.pop();
            }
            if name == "History" && history_depth > 0 {
                history_depth -= 1;
            } else if name == "Binary" && stack.last().map(String::as_str) == Some("Entry") {
                if let (Some(key), Some(ref_id)) =
                    (current_binary_key.take(), current_binary_ref.take())
                {
                    if let Some(entry) = entry_stack.last_mut() {
                        entry.2.push((key, ref_id));
                    }
                }
            } else if name == "Entry" {
                if let Some((Some(uuid), mod_time, refs, is_history)) = entry_stack.pop() {
                    if !refs.is_empty() {
                        if is_history {
                            out.history
                                .insert((uuid, mod_time.unwrap_or_default()), refs);
                        } else {
                            out.active.insert(uuid, refs);
                        }
                    }
                }
            }
            continue;
        }

        let self_closing = raw_tag.ends_with('/');
        let inner = if self_closing {
            raw_tag[..raw_tag.len() - 1].trim()
        } else {
            raw_tag
        };
        let (tag_name, attrs) = match inner.find(char::is_whitespace) {
            Some(idx) => (&inner[..idx], inner[idx..].trim()),
            None => (inner, ""),
        };

        if tag_name == "History" {
            if !self_closing {
                history_depth += 1;
                stack.push(tag_name.to_string());
            }
            continue;
        }

        if tag_name == "Entry" && !self_closing {
            entry_stack.push((None, None, Vec::new(), history_depth > 0));
        } else if tag_name == "Binary" && stack.last().map(String::as_str) == Some("Entry") {
            current_binary_key = None;
            current_binary_ref = None;
        } else if tag_name == "Value"
            && stack.last().map(String::as_str) == Some("Binary")
            && stack.len() >= 2
            && stack[stack.len() - 2] == "Entry"
        {
            if let Some(ref_val) = extract_xml_attr(attrs, "Ref") {
                current_binary_ref = Some(unescape_xml_entities(&ref_val));
            }
        }

        if !self_closing {
            stack.push(tag_name.to_string());
        }
    }

    out
}

/// Minimal XML tag scanner capturing active `<Entry>` `<UUID>` and `<Binary>` `(Key, Ref)` pairs
/// while skipping `<History>` subtrees.
pub(crate) fn parse_entry_binary_refs(xml: &str) -> Vec<(Uuid, Vec<(String, String)>)> {
    parse_all_binary_refs(xml).active.into_iter().collect()
}

fn extract_xml_attr(attrs: &str, name: &str) -> Option<String> {
    let mut rest = attrs;
    while !rest.is_empty() {
        rest = rest.trim_start();
        let eq = rest.find('=')?;
        let attr_name = rest[..eq].trim();
        rest = rest[eq + 1..].trim_start();
        let quote = rest.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        rest = &rest[1..];
        let end_quote = rest.find(quote)?;
        let val = &rest[..end_quote];
        rest = &rest[end_quote + 1..];
        if attr_name == name {
            return Some(val.to_string());
        }
    }
    None
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[1..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &rest[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn walk_active_entries<F>(group: &Group, recycle_id: Option<Uuid>, path: &[String], visitor: &mut F)
where
    F: FnMut(&Entry, Uuid, &[String]),
{
    if recycle_id == Some(group.uuid) {
        return;
    }
    for entry in &group.entries {
        visitor(entry, group.uuid, path);
    }
    for child in &group.groups {
        if recycle_id == Some(child.uuid) {
            continue;
        }
        let mut child_path = path.to_vec();
        child_path.push(child.name.clone());
        walk_active_entries(child, recycle_id, &child_path, visitor);
    }
}

fn find_active_entry(
    group: &Group,
    recycle_id: Option<Uuid>,
    target: Uuid,
) -> Option<(&Entry, Uuid, Vec<String>)> {
    fn search<'a>(
        group: &'a Group,
        recycle_id: Option<Uuid>,
        target: Uuid,
        path: &[String],
    ) -> Option<(&'a Entry, Uuid, Vec<String>)> {
        if recycle_id == Some(group.uuid) {
            return None;
        }
        if let Some(entry) = group.entries.iter().find(|e| e.uuid == target) {
            return Some((entry, group.uuid, path.to_vec()));
        }
        for child in &group.groups {
            if recycle_id == Some(child.uuid) {
                continue;
            }
            let mut child_path = path.to_vec();
            child_path.push(child.name.clone());
            if let Some(found) = search(child, recycle_id, target, &child_path) {
                return Some(found);
            }
        }
        None
    }
    search(group, recycle_id, target, &[])
}

fn find_active_entry_mut(
    group: &mut Group,
    recycle_id: Option<Uuid>,
    target: Uuid,
) -> Option<(&mut Entry, Uuid)> {
    if recycle_id == Some(group.uuid) {
        return None;
    }
    let gid = group.uuid;
    if let Some(idx) = group.entries.iter().position(|e| e.uuid == target) {
        return Some((&mut group.entries[idx], gid));
    }
    for child in &mut group.groups {
        if let Some(found) = find_active_entry_mut(child, recycle_id, target) {
            return Some(found);
        }
    }
    None
}

fn find_active_group(
    group: &Group,
    recycle_id: Option<Uuid>,
    target: Uuid,
    parent: Option<Uuid>,
) -> Option<(&Group, Option<Uuid>)> {
    if recycle_id == Some(group.uuid) {
        return None;
    }
    if group.uuid == target {
        return Some((group, parent));
    }
    for child in &group.groups {
        if let Some(found) = find_active_group(child, recycle_id, target, Some(group.uuid)) {
            return Some(found);
        }
    }
    None
}

fn find_active_group_mut(
    group: &mut Group,
    recycle_id: Option<Uuid>,
    target: Uuid,
) -> Option<&mut Group> {
    if recycle_id == Some(group.uuid) {
        return None;
    }
    if group.uuid == target {
        return Some(group);
    }
    for child in &mut group.groups {
        if let Some(found) = find_active_group_mut(child, recycle_id, target) {
            return Some(found);
        }
    }
    None
}

fn is_descendant_or_self(group: &Group, target: Uuid) -> bool {
    if group.uuid == target {
        return true;
    }
    group
        .groups
        .iter()
        .any(|child| is_descendant_or_self(child, target))
}

fn take_active_group(group: &mut Group, recycle_id: Option<Uuid>, target: Uuid) -> Option<Group> {
    if recycle_id == Some(group.uuid) {
        return None;
    }
    if let Some(idx) = group
        .groups
        .iter()
        .position(|g| g.uuid == target && recycle_id != Some(g.uuid))
    {
        return Some(group.groups.remove(idx));
    }
    for child in &mut group.groups {
        if let Some(taken) = take_active_group(child, recycle_id, target) {
            return Some(taken);
        }
    }
    None
}

fn take_active_entry(group: &mut Group, recycle_id: Option<Uuid>, target: Uuid) -> Option<Entry> {
    if recycle_id == Some(group.uuid) {
        return None;
    }
    if let Some(idx) = group.entries.iter().position(|e| e.uuid == target) {
        return Some(group.entries.remove(idx));
    }
    for child in &mut group.groups {
        if let Some(taken) = take_active_entry(child, recycle_id, target) {
            return Some(taken);
        }
    }
    None
}

fn ensure_recycle_bin_mut(db: &mut Database) -> Uuid {
    if let Some(existing_id) = recycle_bin_uuid(db) {
        if db.root.group_by_uuid(existing_id).is_some() {
            return existing_id;
        }
        let mut recycle_group = Group::new("Recycle Bin");
        recycle_group.uuid = existing_id;
        recycle_group.icon_id = Some(43);
        recycle_group.is_expanded = false;
        recycle_group.enable_autotype = Some("False".to_string());
        recycle_group.enable_searching = Some("False".to_string());
        db.root.groups.push(recycle_group);
        db.meta.recyclebin_changed = Some(Times::now());
        return existing_id;
    }

    let mut recycle_group = Group::new("Recycle Bin");
    let new_id = recycle_group.uuid;
    recycle_group.icon_id = Some(43);
    recycle_group.is_expanded = false;
    recycle_group.enable_autotype = Some("False".to_string());
    recycle_group.enable_searching = Some("False".to_string());
    db.root.groups.push(recycle_group);
    db.meta.recyclebin_uuid = Some(new_id);
    db.meta.recyclebin_changed = Some(Times::now());
    new_id
}

/// Validate text against KeePass XML 1.0 character constraints (`vault_edits.py:edit_text`).
pub fn validate_xml_text(value: &str, required: bool, max_chars: usize) -> VaultResult<()> {
    let char_count = value.chars().count();
    if char_count > max_chars || (required && value.trim().is_empty()) {
        return Err(VaultError::InvalidInput(
            "Text field is empty or exceeds maximum length.".to_string(),
        ));
    }
    let valid_xml = value.chars().all(|c| {
        matches!(c, '\t' | '\n' | '\r')
            || ('\u{0020}'..='\u{D7FF}').contains(&c)
            || ('\u{E000}'..='\u{FFFD}').contains(&c)
            || ('\u{10000}'..='\u{10FFFF}').contains(&c)
    });
    if !valid_xml {
        return Err(VaultError::InvalidInput(
            "Text contains unsupported XML control characters.".to_string(),
        ));
    }
    Ok(())
}

fn save_entry_history(
    entry: &mut Entry,
    max_items: Option<usize>,
    binary_refs: Option<&mut crate::kdbx_attachments::VaultBinaryRefs>,
) {
    let entry_id = entry.uuid;
    let pre_edit_key = entry_last_mod_key(entry);

    let mut snapshot = entry.clone();
    snapshot.history = None;
    let history = entry.history.get_or_insert_with(History::default);
    history.add_entry(snapshot);

    if let Some(limit) = max_items {
        if history.get_entries().len() > limit {
            let mut trimmed = History::default();
            for item in history.get_entries().iter().take(limit).rev() {
                trimmed.add_entry(item.clone());
            }
            entry.history = Some(trimmed);
        }
    }

    if let Some(refs) = binary_refs {
        let kept_mod_times: HashSet<String> = entry
            .history
            .as_ref()
            .map(|h| h.get_entries().iter().map(entry_last_mod_key).collect())
            .unwrap_or_default();

        if kept_mod_times.contains(&pre_edit_key) {
            if let Some(active_refs) = refs.active.get(&entry_id).cloned() {
                refs.history
                    .entry((entry_id, pre_edit_key))
                    .or_insert(active_refs);
            }
        }

        refs.history
            .retain(|(eid, mod_time), _| *eid != entry_id || kept_mod_times.contains(mod_time));
    }
}

fn set_entry_field(entry: &mut Entry, key: &str, value: &str, protect: bool) {
    if value.is_empty() {
        entry.fields.remove(key);
    } else if protect {
        entry.fields.insert(
            key.to_string(),
            Value::Protected(value.as_bytes().to_vec().into()),
        );
    } else {
        entry
            .fields
            .insert(key.to_string(), Value::Unprotected(value.to_string()));
    }
}

fn create_group_in_db(db: &mut Database, parent_id: Option<Uuid>, name: &str) -> VaultResult<Uuid> {
    validate_xml_text(name, true, MAX_FIELD_CHARS)?;
    let recycle_id = recycle_bin_uuid(db);
    let target_parent = parent_id.unwrap_or(db.root.uuid);
    let parent_group =
        find_active_group_mut(&mut db.root, recycle_id, target_parent).ok_or_else(|| {
            VaultError::InvalidInput("Destination parent group is unavailable.".to_string())
        })?;
    let child = Group::new(name);
    let child_id = child.uuid;
    parent_group.groups.push(child);
    Ok(child_id)
}

fn rename_group_in_db(db: &mut Database, group_id: Uuid, new_name: &str) -> VaultResult<()> {
    validate_xml_text(new_name, true, MAX_FIELD_CHARS)?;
    if group_id == db.root.uuid {
        return Err(VaultError::InvalidInput(
            "Cannot rename the root group via this operation.".to_string(),
        ));
    }
    let recycle_id = recycle_bin_uuid(db);
    let group = find_active_group_mut(&mut db.root, recycle_id, group_id)
        .ok_or_else(|| VaultError::InvalidInput("Group is unavailable.".to_string()))?;
    group.name = new_name.to_string();
    group.times.set_last_modification(Times::now());
    Ok(())
}

fn move_group_in_db(
    db: &mut Database,
    group_id: Uuid,
    new_parent_id: Option<Uuid>,
) -> VaultResult<()> {
    if group_id == db.root.uuid {
        return Err(VaultError::InvalidInput(
            "Cannot move the vault root group.".to_string(),
        ));
    }
    let recycle_id = recycle_bin_uuid(db);
    let dest_id = new_parent_id.unwrap_or(db.root.uuid);

    // Ensure both group and destination are active, and destination is not inside group's subtree.
    let (group_ref, current_parent) = find_active_group(&db.root, recycle_id, group_id, None)
        .ok_or_else(|| VaultError::InvalidInput("Group is unavailable.".to_string()))?;
    if is_descendant_or_self(group_ref, dest_id) {
        return Err(VaultError::Cycle);
    }
    find_active_group(&db.root, recycle_id, dest_id, None)
        .ok_or_else(|| VaultError::InvalidInput("Destination group is unavailable.".to_string()))?;

    if current_parent == Some(dest_id) {
        return Ok(());
    }

    let mut moved = take_active_group(&mut db.root, recycle_id, group_id)
        .ok_or_else(|| VaultError::InvalidInput("Group is unavailable.".to_string()))?;
    let now = Times::now();
    moved.times.set_location_changed(now);
    moved.times.set_last_modification(now);

    let dest = find_active_group_mut(&mut db.root, recycle_id, dest_id)
        .ok_or_else(|| VaultError::InvalidInput("Destination group is unavailable.".to_string()))?;
    dest.groups.push(moved);
    Ok(())
}

fn recycle_group_in_db(db: &mut Database, group_id: Uuid) -> VaultResult<()> {
    if db.meta.recyclebin_enabled != Some(true) {
        return Err(VaultError::RecycleBinDisabled);
    }
    if group_id == db.root.uuid {
        return Err(VaultError::InvalidInput(
            "Cannot recycle the vault root group.".to_string(),
        ));
    }
    let recycle_id = recycle_bin_uuid(db);
    let mut group = take_active_group(&mut db.root, recycle_id, group_id)
        .ok_or_else(|| VaultError::InvalidInput("Group is unavailable.".to_string()))?;
    let now = Times::now();
    group.times.set_location_changed(now);
    group.times.set_last_modification(now);

    let bin_id = ensure_recycle_bin_mut(db);
    let bin_group = db
        .root
        .group_by_uuid_mut(bin_id)
        .ok_or_else(|| VaultError::SaveFailed("Recycle Bin group missing.".to_string()))?;
    bin_group.groups.push(group);
    Ok(())
}

fn create_entry_in_db(
    db: &mut Database,
    parent_id: Uuid,
    input: CreateEntryInput,
) -> VaultResult<Uuid> {
    validate_xml_text(&input.title, true, MAX_FIELD_CHARS)?;
    validate_xml_text(&input.username, false, MAX_FIELD_CHARS)?;
    validate_xml_text(&input.url, false, MAX_FIELD_CHARS)?;
    if let Some(ref notes) = input.notes {
        validate_xml_text(notes, false, RESPONSE_LIMIT)?;
    }

    let password = match (input.generate_password, input.password) {
        (true, Some(_)) => {
            return Err(VaultError::InvalidInput(
                "Cannot combine generate_password with an explicit password.".to_string(),
            ));
        }
        (true, None) => KdbxVault::generate_password(32),
        (false, Some(pw)) => {
            validate_xml_text(&pw, false, MAX_FIELD_CHARS)?;
            pw
        }
        (false, None) => Zeroizing::new(String::new()),
    };

    if !input.allow_root && parent_id == db.root.uuid {
        return Err(VaultError::ChooseEntryGroup);
    }

    let recycle_id = recycle_bin_uuid(db);
    let prot = db.meta.memory_protection.clone().unwrap_or_default();
    let parent_group = find_active_group_mut(&mut db.root, recycle_id, parent_id)
        .ok_or_else(|| VaultError::InvalidInput("Destination group is unavailable.".to_string()))?;

    let mut entry = Entry::new();
    set_entry_field(&mut entry, "Title", &input.title, prot.protect_title);
    set_entry_field(
        &mut entry,
        "UserName",
        &input.username,
        prot.protect_username,
    );
    set_entry_field(&mut entry, "URL", &input.url, prot.protect_url);
    set_entry_field(&mut entry, "Password", &password, true);
    if let Some(ref notes) = input.notes {
        set_entry_field(&mut entry, "Notes", notes, prot.protect_notes);
    }
    let entry_id = entry.uuid;
    parent_group.entries.push(entry);
    Ok(entry_id)
}

fn update_entry_in_db(
    db: &mut Database,
    entry_id: Uuid,
    input: UpdateEntryInput,
    binary_refs: Option<&mut crate::kdbx_attachments::VaultBinaryRefs>,
) -> VaultResult<bool> {
    if let Some(ref title) = input.title {
        validate_xml_text(title, true, MAX_FIELD_CHARS)?;
    }
    if let Some(ref username) = input.username {
        validate_xml_text(username, false, MAX_FIELD_CHARS)?;
    }
    if let Some(ref url) = input.url {
        validate_xml_text(url, false, MAX_FIELD_CHARS)?;
    }
    if let Some(ref notes) = input.notes {
        validate_xml_text(notes, false, RESPONSE_LIMIT)?;
    }

    let resolved_password = match (input.generate_password, input.password) {
        (true, Some(_)) => {
            return Err(VaultError::InvalidInput(
                "Cannot combine generate_password with an explicit password.".to_string(),
            ));
        }
        (true, None) => Some(KdbxVault::generate_password(32)),
        (false, Some(pw)) => {
            validate_xml_text(&pw, false, MAX_FIELD_CHARS)?;
            Some(pw)
        }
        (false, None) => None,
    };

    let recycle_id = recycle_bin_uuid(db);
    let prot = db.meta.memory_protection.clone().unwrap_or_default();
    let max_history = db.meta.history_max_items;
    let (entry, _) = find_active_entry_mut(&mut db.root, recycle_id, entry_id)
        .ok_or_else(|| VaultError::InvalidInput("Entry is unavailable.".to_string()))?;

    let title_changed = input
        .title
        .as_deref()
        .is_some_and(|t| t != entry.get_title().unwrap_or(""));
    let username_changed = input
        .username
        .as_deref()
        .is_some_and(|u| u != entry.get_username().unwrap_or(""));
    let url_changed = input
        .url
        .as_deref()
        .is_some_and(|u| u != entry.get_url().unwrap_or(""));
    let notes_changed = input
        .notes
        .as_deref()
        .is_some_and(|n| n != entry.get("Notes").unwrap_or(""));
    let password_changed = resolved_password
        .as_deref()
        .is_some_and(|p| p != entry.get_password().unwrap_or(""));

    if title_changed || username_changed || url_changed || notes_changed || password_changed {
        let max_existing_mod = entry
            .times
            .get_last_modification()
            .copied()
            .into_iter()
            .chain(
                entry
                    .history
                    .iter()
                    .flat_map(|h| h.get_entries())
                    .filter_map(|snap| snap.times.get_last_modification().copied()),
            )
            .max();
        save_entry_history(entry, max_history, binary_refs);
        if let Some(ref title) = input.title {
            set_entry_field(entry, "Title", title, prot.protect_title);
        }
        if let Some(ref username) = input.username {
            set_entry_field(entry, "UserName", username, prot.protect_username);
        }
        if let Some(ref url) = input.url {
            set_entry_field(entry, "URL", url, prot.protect_url);
        }
        if let Some(ref notes) = input.notes {
            set_entry_field(entry, "Notes", notes, prot.protect_notes);
        }
        if let Some(ref pw) = resolved_password {
            set_entry_field(entry, "Password", pw, true);
        }
        let now = Times::now();
        let next_mod = match max_existing_mod {
            Some(prev) if now <= prev => prev + chrono::Duration::seconds(1),
            _ => now,
        };
        entry.times.set_last_modification(next_mod);
    }

    Ok(username_changed || password_changed)
}

fn move_entry_in_db(
    db: &mut Database,
    entry_id: Uuid,
    new_parent_id: Uuid,
    allow_root: bool,
) -> VaultResult<()> {
    if !allow_root && new_parent_id == db.root.uuid {
        return Err(VaultError::ChooseEntryGroup);
    }
    let recycle_id = recycle_bin_uuid(db);
    let (_, current_parent, _) = find_active_entry(&db.root, recycle_id, entry_id)
        .ok_or_else(|| VaultError::InvalidInput("Entry is unavailable.".to_string()))?;
    find_active_group(&db.root, recycle_id, new_parent_id, None)
        .ok_or_else(|| VaultError::InvalidInput("Destination group is unavailable.".to_string()))?;

    if current_parent == new_parent_id {
        return Ok(());
    }

    let mut moved = take_active_entry(&mut db.root, recycle_id, entry_id)
        .ok_or_else(|| VaultError::InvalidInput("Entry is unavailable.".to_string()))?;
    let now = Times::now();
    moved.times.set_location_changed(now);
    moved.times.set_last_modification(now);

    let dest = find_active_group_mut(&mut db.root, recycle_id, new_parent_id)
        .ok_or_else(|| VaultError::InvalidInput("Destination group is unavailable.".to_string()))?;
    dest.entries.push(moved);
    Ok(())
}

fn recycle_entry_in_db(db: &mut Database, entry_id: Uuid) -> VaultResult<()> {
    if db.meta.recyclebin_enabled != Some(true) {
        return Err(VaultError::RecycleBinDisabled);
    }
    let recycle_id = recycle_bin_uuid(db);
    let mut entry = take_active_entry(&mut db.root, recycle_id, entry_id)
        .ok_or_else(|| VaultError::InvalidInput("Entry is unavailable.".to_string()))?;
    let now = Times::now();
    entry.times.set_location_changed(now);
    entry.times.set_last_modification(now);

    let bin_id = ensure_recycle_bin_mut(db);
    let bin_group = db
        .root
        .group_by_uuid_mut(bin_id)
        .ok_or_else(|| VaultError::SaveFailed("Recycle Bin group missing.".to_string()))?;
    bin_group.entries.push(entry);
    Ok(())
}

fn delete_group_permanently_in_db(db: &mut Database, group_id: Uuid) -> VaultResult<()> {
    if group_id == db.root.uuid {
        return Err(VaultError::InvalidInput(
            "Cannot delete the vault root group.".to_string(),
        ));
    }
    let recycle_id = recycle_bin_uuid(db);
    let _removed = take_active_group(&mut db.root, recycle_id, group_id)
        .ok_or_else(|| VaultError::InvalidInput("Group is unavailable.".to_string()))?;
    Ok(())
}

fn delete_entry_permanently_in_db(db: &mut Database, entry_id: Uuid) -> VaultResult<()> {
    let recycle_id = recycle_bin_uuid(db);
    let _removed = take_active_entry(&mut db.root, recycle_id, entry_id)
        .ok_or_else(|| VaultError::InvalidInput("Entry is unavailable.".to_string()))?;
    Ok(())
}

fn apply_edit_to_db(
    db: &mut Database,
    spec: &VaultEditSpec,
    is_agent: bool,
    binary_refs: Option<&mut crate::kdbx_attachments::VaultBinaryRefs>,
) -> VaultResult<(Uuid, bool)> {
    match spec {
        VaultEditSpec::CreateGroup { parent_id, name } => {
            let id = create_group_in_db(db, *parent_id, name)?;
            Ok((id, false))
        }
        VaultEditSpec::RenameGroup { group_id, name } => {
            rename_group_in_db(db, *group_id, name)?;
            Ok((*group_id, false))
        }
        VaultEditSpec::MoveGroup {
            group_id,
            parent_id,
        } => {
            move_group_in_db(db, *group_id, *parent_id)?;
            Ok((*group_id, false))
        }
        VaultEditSpec::RecycleGroup { group_id } => {
            recycle_group_in_db(db, *group_id)?;
            Ok((*group_id, false))
        }
        VaultEditSpec::DeleteGroup { group_id } => {
            if is_agent {
                return Err(VaultError::InvalidInput(
                    "Agents cannot permanently delete groups.".to_string(),
                ));
            }
            delete_group_permanently_in_db(db, *group_id)?;
            Ok((*group_id, false))
        }
        VaultEditSpec::CreateEntry {
            parent_id,
            title,
            username,
            url,
            notes,
            password,
            generate_password,
        } => {
            let id = create_entry_in_db(
                db,
                *parent_id,
                CreateEntryInput {
                    title: title.clone(),
                    username: username.clone(),
                    url: url.clone(),
                    notes: notes.clone(),
                    password: password
                        .as_ref()
                        .map(|p| Zeroizing::new(p.as_str().to_owned())),
                    generate_password: *generate_password,
                    allow_root: !is_agent,
                },
            )?;
            Ok((id, false))
        }
        VaultEditSpec::UpdateEntry {
            entry_id,
            title,
            username,
            url,
            notes,
            password,
            generate_password,
        } => {
            let rotated = update_entry_in_db(
                db,
                *entry_id,
                UpdateEntryInput {
                    title: title.clone(),
                    username: username.clone(),
                    url: url.clone(),
                    notes: notes.clone(),
                    password: password
                        .as_ref()
                        .map(|p| Zeroizing::new(p.as_str().to_owned())),
                    generate_password: *generate_password,
                },
                binary_refs,
            )?;
            Ok((*entry_id, rotated))
        }
        VaultEditSpec::MoveEntry {
            entry_id,
            parent_id,
        } => {
            move_entry_in_db(db, *entry_id, *parent_id, !is_agent)?;
            Ok((*entry_id, false))
        }
        VaultEditSpec::RecycleEntry { entry_id } => {
            recycle_entry_in_db(db, *entry_id)?;
            Ok((*entry_id, false))
        }
        VaultEditSpec::DeleteEntry { entry_id } => {
            if is_agent {
                return Err(VaultError::InvalidInput(
                    "Agents cannot permanently delete entries.".to_string(),
                ));
            }
            delete_entry_permanently_in_db(db, *entry_id)?;
            Ok((*entry_id, false))
        }
        VaultEditSpec::ReplacePassword {
            entry_id,
            password,
            generate_password,
        } => {
            if !*generate_password && password.is_none() {
                return Err(VaultError::InvalidInput(
                    "ReplacePassword requires either password or generate_password=true."
                        .to_string(),
                ));
            }
            let rotated = update_entry_in_db(
                db,
                *entry_id,
                UpdateEntryInput {
                    password: password
                        .as_ref()
                        .map(|p| Zeroizing::new(p.as_str().to_owned())),
                    generate_password: *generate_password,
                    ..Default::default()
                },
                binary_refs,
            )?;
            Ok((*entry_id, rotated))
        }
    }
}

/// Atomically replace/create `target_path` from a flushed+synced temp file in the same directory.
/// Returns `true` if parent directory fsync also succeeded (`durable`).
fn publish_temp_file(
    staged: NamedTempFile,
    target_path: &Path,
    preserve_permissions: Option<fs::Permissions>,
) -> VaultResult<bool> {
    #[cfg(unix)]
    {
        if let Some(perms) = preserve_permissions {
            fs::set_permissions(staged.path(), perms)
                .map_err(|err| VaultError::SaveFailed(err.to_string()))?;
        }
        staged
            .persist(target_path)
            .map_err(|err| VaultError::SaveFailed(err.error.to_string()))?;

        let parent_dir = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let durable = fs::File::open(parent_dir)
            .and_then(|dir| dir.sync_all())
            .is_ok();
        Ok(durable)
    }

    #[cfg(windows)]
    {
        let _ = preserve_permissions;
        let temp_path = staged.into_temp_path();
        // Stamp owner-only ACL and explicit TokenUser Owner SID on the staged temp file BEFORE
        // replacing so (a) it never sits on disk with inherited parent DACLs and (b) under an
        // elevated Administrator token (default TokenOwner = BUILTIN\Administrators), ReplaceFileW
        // preserves both the target's DACL and the canonical user Owner SID.
        windows_restrict_file_to_owner(temp_path.as_ref())?;
        if target_path.exists() {
            windows_replace_file(target_path, temp_path.as_ref())?;
        } else {
            windows_move_file_replace(temp_path.as_ref(), target_path)?;
            windows_restrict_file_to_owner(target_path)?;
        }
        // The replacement consumed/moved the temp file; do not let TempPath unlink it.
        let _ = temp_path.keep();
        Ok(true)
    }
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn str_to_wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn windows_replace_file(target_path: &Path, replacement_path: &Path) -> VaultResult<()> {
    // Use REPLACEFILE_WRITE_THROUGH only (never REPLACEFILE_IGNORE_MERGE_ERRORS) so
    // ReplaceFileW fails closed if preserving the target vault's NTFS ACL fails.
    const REPLACEFILE_WRITE_THROUGH: u32 = 0x0000_0001;

    #[link(name = "kernel32")]
    extern "system" {
        fn ReplaceFileW(
            lp_replaced_file_name: *const u16,
            lp_replacement_file_name: *const u16,
            lp_backup_file_name: *const u16,
            dw_replace_flags: u32,
            lp_exclude: *const core::ffi::c_void,
            lp_reserved: *const core::ffi::c_void,
        ) -> i32;
    }

    let replaced_w = to_wide_null(target_path);
    let replacement_w = to_wide_null(replacement_path);
    let ok = unsafe {
        ReplaceFileW(
            replaced_w.as_ptr(),
            replacement_w.as_ptr(),
            std::ptr::null(),
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::NotFound {
        windows_restrict_file_to_owner(replacement_path)?;
        windows_move_file_replace(replacement_path, target_path)?;
        windows_restrict_file_to_owner(target_path)?;
        return Ok(());
    }
    Err(VaultError::SaveFailed(err.to_string()))
}

#[cfg(windows)]
fn windows_restrict_file_to_owner(path: &Path) -> VaultResult<()> {
    use core::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            security_descriptor: *mut c_void,
            owner: *mut *mut c_void,
            owner_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let meta = fs::symlink_metadata(path).map_err(|err| {
        VaultError::SaveFailed(format!("Failed to inspect vault file metadata: {err}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VaultError::SaveFailed(
            "Refusing to apply owner-only NTFS ACL to a symlink or non-regular file.".to_string(),
        ));
    }

    let mut token_raw: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if ok == 0 || token_raw.is_null() {
        return Err(VaultError::SaveFailed(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let token = HandleGuard(token_raw);

    let mut needed: u32 = 0;
    let first = unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if first == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(VaultError::SaveFailed(format!(
                "GetTokenInformation probe failed: {err}"
            )));
        }
    }
    if needed < std::mem::size_of::<TokenUser>() as u32 {
        return Err(VaultError::SaveFailed(
            "GetTokenInformation returned invalid buffer length.".to_string(),
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(VaultError::SaveFailed(format!(
            "GetTokenInformation failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TokenUser) };
    if token_user.user.sid.is_null() {
        return Err(VaultError::SaveFailed(
            "Current process token has a null user SID.".to_string(),
        ));
    }

    let mut sid_w_ptr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut sid_w_ptr) };
    if ok == 0 || sid_w_ptr.is_null() {
        return Err(VaultError::SaveFailed(format!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _sid_guard = LocalMemGuard(sid_w_ptr.cast::<c_void>());
    let mut sid_len = 0usize;
    while unsafe { *sid_w_ptr.add(sid_len) } != 0 {
        sid_len += 1;
    }
    let owner_sid = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_w_ptr, sid_len) })
        .map_err(|err| {
        VaultError::SaveFailed(format!("Owner SID UTF-16 decode failed: {err}"))
    })?;

    // Protected owner-only DACL matching keeper_win_sandbox::restrict_path_to_owner.
    let sddl = format!("O:{owner_sid}D:P(A;;FA;;;{owner_sid})");
    let sddl_w = str_to_wide_null(&sddl);
    let mut sd: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(VaultError::SaveFailed(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _sd_guard = LocalMemGuard(sd);

    let mut powner: *mut c_void = std::ptr::null_mut();
    let mut owner_defaulted: i32 = 0;
    let ok = unsafe { GetSecurityDescriptorOwner(sd, &mut powner, &mut owner_defaulted) };
    if ok == 0 || powner.is_null() {
        return Err(VaultError::SaveFailed(
            "Owner-only SDDL produced an empty owner SID.".to_string(),
        ));
    }

    let mut dacl_present: i32 = 0;
    let mut pdacl: *mut c_void = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    let ok = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted)
    };
    if ok == 0 || dacl_present == 0 || pdacl.is_null() {
        return Err(VaultError::SaveFailed(
            "Owner-only SDDL produced an empty DACL.".to_string(),
        ));
    }

    let mut path_w = to_wide_null(path);
    let win32_err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            powner,
            std::ptr::null_mut(),
            pdacl,
            std::ptr::null_mut(),
        )
    };
    if win32_err != 0 {
        return Err(VaultError::SaveFailed(format!(
            "SetNamedSecurityInfoW failed with Win32 error {win32_err}."
        )));
    }

    Ok(())
}

#[cfg(windows)]
fn windows_move_file_replace(src: &Path, dst: &Path) -> VaultResult<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 1;
    const MOVEFILE_WRITE_THROUGH: u32 = 8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(VaultError::SaveFailed(
            std::io::Error::last_os_error().to_string(),
        ))
    }
}

#[cfg(test)]
mod internal_tests {
    use super::*;
    use keepass::db::{BinaryAttachment, HeaderAttachment};

    #[test]
    fn extract_entry_attachments_resolves_kdbx4_and_kdbx3_binaries() {
        use base64::Engine as _;

        let mut db = Database::new(KdbxVault::fast_test_config());
        let mut entry = Entry::new();
        let entry_id = entry.uuid;
        set_entry_field(&mut entry, "Title", "WithAtt", false);
        db.root.entries.push(entry);

        db.header_attachments.push(HeaderAttachment {
            flags: 0,
            content:
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nkdbx4-key\n-----END OPENSSH PRIVATE KEY-----"
                    .to_vec(),
        });
        db.meta.binaries.binaries.push(BinaryAttachment {
            identifier: Some("k3".to_string()),
            compressed: false,
            content: b"legacy-cert".to_vec(),
        });

        let uuid_b64 = base64::engine::general_purpose::STANDARD.encode(entry_id.as_bytes());
        let xml = format!(
            r#"<KeePassFile><Root><Group>
                <Entry>
                    <UUID>{uuid_b64}</UUID>
                    <Binary><Key>id_ed25519</Key><Value Ref="0"/></Binary>
                    <Binary><Key>ca.pub</Key><Value Ref="k3"/></Binary>
                </Entry>
            </Group></Root></KeePassFile>"#
        );

        let resolved = extract_entry_attachments(&db, xml.as_bytes());
        let snap = build_owner_snapshot(&db, &resolved);
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(
            snap.entries[0].attachments,
            vec![
                AttachmentMeta {
                    name: "ca.pub".to_string(),
                    size: 11,
                },
                AttachmentMeta {
                    name: "id_ed25519".to_string(),
                    size: 79,
                },
            ]
        );
        let snap_json = serde_json::to_string(&snap).unwrap();
        assert!(!snap_json.contains("kdbx4-key"));
        assert!(!snap_json.contains("legacy-cert"));

        let vault = KdbxVault {
            database: db,
            path: None,
            stamp: None,
            fingerprint: String::new(),
            key: None,
            attachments: resolved,
            entry_binary_refs: crate::kdbx_attachments::VaultBinaryRefs::default(),
        };
        let ssh = vault
            .ssh_credentials(entry_id, None, Some("id_ed25519"))
            .unwrap();
        assert!(ssh.private_key.unwrap().contains("kdbx4-key"));
        assert_eq!(
            vault
                .entry_attachment(entry_id, "ca.pub")
                .unwrap()
                .as_slice(),
            b"legacy-cert"
        );
    }

    #[test]
    fn history_respects_history_max_items_limit() {
        let mut db = Database::new(KdbxVault::fast_test_config());
        db.meta.history_max_items = Some(2);
        let gid = create_group_in_db(&mut db, None, "Grp").unwrap();
        let eid = create_entry_in_db(
            &mut db,
            gid,
            CreateEntryInput {
                title: "Item".to_string(),
                password: Some(Zeroizing::new("p0".to_string())),
                ..Default::default()
            },
        )
        .unwrap();

        for p in ["p1", "p2", "p3"] {
            update_entry_in_db(
                &mut db,
                eid,
                UpdateEntryInput {
                    password: Some(Zeroizing::new(p.to_string())),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        }
        let (entry, _, _) = find_active_entry(&db.root, None, eid).unwrap();
        let hist = entry.history.as_ref().unwrap().get_entries();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].get_password(), Some("p2"));
        assert_eq!(hist[1].get_password(), Some("p1"));
    }

    #[test]
    fn binary_attachments_survive_unrelated_and_same_entry_edits_and_fail_closed_if_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("with_attachments.kdbx");
        let password = "att-roundtrip-password";

        let mut db = Database::new(KdbxVault::fast_test_config());
        db.root.name = "Vault".to_string();
        db.meta.recyclebin_enabled = Some(true);
        db.meta.history_max_items = Some(10);

        let group_id = create_group_in_db(&mut db, None, "Infra").unwrap();
        let ssh_entry_id = create_entry_in_db(
            &mut db,
            group_id,
            CreateEntryInput {
                title: "Bastion SSH".to_string(),
                username: "ops".to_string(),
                url: "ssh://bastion.example.test:22".to_string(),
                notes: Some("primary bastion".to_string()),
                password: Some(Zeroizing::new("key-passphrase".to_string())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
        let other_entry_id = create_entry_in_db(
            &mut db,
            group_id,
            CreateEntryInput {
                title: "Web App".to_string(),
                username: "web".to_string(),
                url: "https://web.example.test/".to_string(),
                notes: None,
                password: Some(Zeroizing::new("web-secret-1".to_string())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();

        let ssh_key_bytes =
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmV4YW1wbGU=\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_vec();
        let xml_special_bytes = vec![0x00, 0x01, 0x7f, 0xff, 0x42, 0x99];
        db.header_attachments.push(HeaderAttachment {
            flags: 1,
            content: ssh_key_bytes.clone(),
        });
        db.header_attachments.push(HeaderAttachment {
            flags: 0,
            content: xml_special_bytes.clone(),
        });

        // Create a pre-existing <History> snapshot on `ssh_entry_id` that also holds an attachment.
        update_entry_in_db(
            &mut db,
            ssh_entry_id,
            UpdateEntryInput {
                notes: Some("primary bastion v2".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();

        let key_material = VaultKeyMaterial {
            password: Some(Zeroizing::new(password.to_string())),
            keyfile_bytes: None,
        };
        let mut raw_without_refs = Vec::new();
        db.save(
            &mut raw_without_refs,
            key_material.to_database_key().unwrap(),
        )
        .unwrap();

        // Discover the immutable <LastModificationTime> of the <History><Entry> snapshot.
        let base_xml_bytes = Database::get_xml(
            &mut Cursor::new(&raw_without_refs),
            key_material.to_database_key().unwrap(),
        )
        .unwrap();
        let base_xml = std::str::from_utf8(&base_xml_bytes).unwrap();
        let hist_section = base_xml
            .split("<History>")
            .nth(1)
            .expect("expected <History> section");
        let hist_mod_time = hist_section
            .split("<LastModificationTime>")
            .nth(1)
            .and_then(|s| s.split("</LastModificationTime>").next())
            .expect("expected <LastModificationTime> in history entry")
            .trim()
            .to_string();

        let mut refs = crate::kdbx_attachments::VaultBinaryRefs::default();
        refs.active.insert(
            ssh_entry_id,
            vec![
                ("id_ed25519".to_string(), "0".to_string()),
                ("ca & cert <1>.der".to_string(), "1".to_string()),
            ],
        );
        refs.history.insert(
            (ssh_entry_id, hist_mod_time.clone()),
            vec![("id_ed25519".to_string(), "0".to_string())],
        );

        // Inject initial active AND historical <Binary> references to create a realistic KDBX4 file.
        let initial_bytes = crate::kdbx_attachments::inject_binary_refs_into_kdbx4(
            &raw_without_refs,
            Some(password),
            None,
            &refs,
        )
        .unwrap();
        fs::write(&path, &*initial_bytes).unwrap();

        // Open vault, verify initial attachments, then perform an UNRELATED edit via stage_edit + commit.
        let mut vault =
            KdbxVault::open(&path, Zeroizing::new(password.to_string()), None, true).unwrap();
        assert_eq!(
            vault
                .entry_attachment(ssh_entry_id, "id_ed25519")
                .unwrap()
                .as_slice(),
            ssh_key_bytes.as_slice()
        );
        assert_eq!(
            vault
                .entry_attachment(ssh_entry_id, "ca & cert <1>.der")
                .unwrap()
                .as_slice(),
            xml_special_bytes.as_slice()
        );

        let staged = vault
            .stage_edit(
                &VaultEditSpec::UpdateEntry {
                    entry_id: other_entry_id,
                    title: Some("Web App Updated".to_string()),
                    username: None,
                    url: None,
                    notes: Some("edited without losing attachments".to_string()),
                    password: None,
                    generate_password: false,
                },
                true,
            )
            .unwrap();
        let outcome = staged.commit(&mut vault).unwrap();
        assert_eq!(outcome.id, other_entry_id);

        // Also edit the attached entry itself (generating <History>) and save via `save()`.
        vault
            .update_entry(
                ssh_entry_id,
                UpdateEntryInput {
                    notes: Some("updated bastion notes".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        vault.save().unwrap();

        // Re-open fresh from disk and assert ALL edits, passwords, AND attachments survived intact!
        let reopened =
            KdbxVault::open(&path, Zeroizing::new(password.to_string()), None, false).unwrap();
        let snap = reopened.owner_snapshot();
        let other_snap = snap
            .entries
            .iter()
            .find(|e| e.id == other_entry_id)
            .unwrap();
        assert_eq!(other_snap.title, "Web App Updated");
        assert_eq!(other_snap.notes, "edited without losing attachments");
        assert_eq!(
            reopened.entry_password(other_entry_id).unwrap().as_str(),
            "web-secret-1"
        );

        let ssh_snap = snap.entries.iter().find(|e| e.id == ssh_entry_id).unwrap();
        assert_eq!(ssh_snap.notes, "updated bastion notes");
        assert_eq!(reopened.entry_history_count(ssh_entry_id).unwrap(), 2);
        // Verify BOTH the pre-existing AND newly-created <History><Entry><Binary> references
        // survived unrelated + same-entry edits!
        assert_eq!(
            reopened
                .entry_binary_refs
                .history
                .get(&(ssh_entry_id, hist_mod_time.clone())),
            Some(&vec![("id_ed25519".to_string(), "0".to_string())])
        );
        assert_eq!(reopened.entry_binary_refs.history.len(), 2);
        let new_hist_refs = reopened
            .entry_binary_refs
            .history
            .iter()
            .find(|((eid, mod_time), _)| *eid == ssh_entry_id && mod_time != &hist_mod_time)
            .map(|(_, refs)| refs.clone())
            .expect("newly created history snapshot must inherit active <Binary> refs");
        assert_eq!(
            new_hist_refs,
            vec![
                ("id_ed25519".to_string(), "0".to_string()),
                ("ca & cert <1>.der".to_string(), "1".to_string()),
            ]
        );
        assert_eq!(
            ssh_snap.attachments,
            vec![
                AttachmentMeta {
                    name: "ca & cert <1>.der".to_string(),
                    size: xml_special_bytes.len(),
                },
                AttachmentMeta {
                    name: "id_ed25519".to_string(),
                    size: ssh_key_bytes.len(),
                },
            ]
        );
        assert_eq!(
            reopened
                .entry_attachment(ssh_entry_id, "id_ed25519")
                .unwrap()
                .as_slice(),
            ssh_key_bytes.as_slice()
        );
        assert_eq!(
            reopened
                .entry_attachment(ssh_entry_id, "ca & cert <1>.der")
                .unwrap()
                .as_slice(),
            xml_special_bytes.as_slice()
        );
        let ssh_creds = reopened
            .ssh_credentials(ssh_entry_id, None, Some("id_ed25519"))
            .unwrap();
        assert_eq!(
            ssh_creds.private_key.as_ref().unwrap().as_str(),
            std::str::from_utf8(&ssh_key_bytes).unwrap()
        );
        assert_eq!(ssh_creds.password.as_str(), "key-passphrase");

        // Fail-closed guard check: passing raw_without_refs (which lacks <Binary>) must FAIL!
        let guard_err = verify_saved_attachments(
            &raw_without_refs,
            &vault.database,
            &key_material,
            &vault.entry_binary_refs,
            &vault.attachments,
        );
        assert!(
            matches!(guard_err, Err(VaultError::SaveFailed(_))),
            "expected fail-closed SaveFailed when attachments are missing, got {guard_err:?}"
        );
    }

    #[test]
    fn format_kdbx4_timestamp_matches_keepass_xml_serialization() {
        let mut db = Database::new(KdbxVault::fast_test_config());
        let gid = create_group_in_db(&mut db, None, "Grp").unwrap();
        let eid = create_entry_in_db(
            &mut db,
            gid,
            CreateEntryInput {
                title: "StampCheck".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let expected_dt =
            chrono::NaiveDateTime::parse_from_str("2026-05-17T14:23:45", "%Y-%m-%dT%H:%M:%S")
                .unwrap();
        {
            let (entry, _) = find_active_entry_mut(&mut db.root, None, eid).unwrap();
            entry.times.set_last_modification(expected_dt);
        }

        let key = DatabaseKey::new().with_password("pw");
        let mut raw = Vec::new();
        db.save(&mut raw, key).unwrap();
        let xml_bytes = Database::get_xml(
            &mut Cursor::new(&raw),
            DatabaseKey::new().with_password("pw"),
        )
        .unwrap();
        let xml = std::str::from_utf8(&xml_bytes).unwrap();
        let entry_section = xml.split("<Entry>").nth(1).unwrap();
        let xml_mod_time = entry_section
            .split("<LastModificationTime>")
            .nth(1)
            .and_then(|s| s.split("</LastModificationTime>").next())
            .unwrap()
            .trim();

        assert_eq!(format_kdbx4_timestamp(&expected_dt), xml_mod_time);
    }

    #[test]
    fn history_max_items_pruning_preserves_remaining_history_and_active_binary_refs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pruned_history_attachments.kdbx");
        let password = "prune-history-password";

        let mut db = Database::new(KdbxVault::fast_test_config());
        db.root.name = "PruneVault".to_string();
        db.meta.recyclebin_enabled = Some(true);
        db.meta.history_max_items = Some(2);

        let group_id = create_group_in_db(&mut db, None, "Servers").unwrap();
        let entry_id = create_entry_in_db(
            &mut db,
            group_id,
            CreateEntryInput {
                title: "Prod Host".to_string(),
                username: "deploy".to_string(),
                url: "ssh://prod.example.test:22".to_string(),
                notes: Some("v0".to_string()),
                password: Some(Zeroizing::new("pass-0".to_string())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();

        let key_bytes =
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nprod-key\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_vec();
        let cert_bytes = b"ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5".to_vec();
        db.header_attachments.push(HeaderAttachment {
            flags: 1,
            content: key_bytes.clone(),
        });
        db.header_attachments.push(HeaderAttachment {
            flags: 0,
            content: cert_bytes.clone(),
        });

        // Create one pre-existing history snapshot before initial save.
        update_entry_in_db(
            &mut db,
            entry_id,
            UpdateEntryInput {
                notes: Some("v1".to_string()),
                ..Default::default()
            },
            None,
        )
        .unwrap();

        let key_material = VaultKeyMaterial {
            password: Some(Zeroizing::new(password.to_string())),
            keyfile_bytes: None,
        };
        let mut raw = Vec::new();
        db.save(&mut raw, key_material.to_database_key().unwrap())
            .unwrap();

        let (entry_ref, _, _) = find_active_entry(&db.root, None, entry_id).unwrap();
        let oldest_hist_key =
            entry_last_mod_key(&entry_ref.history.as_ref().unwrap().get_entries()[0]);
        let expected_active_refs = vec![
            ("id_ed25519".to_string(), "0".to_string()),
            ("id_ed25519-cert.pub".to_string(), "1".to_string()),
        ];

        let mut initial_refs = crate::kdbx_attachments::VaultBinaryRefs::default();
        initial_refs
            .active
            .insert(entry_id, expected_active_refs.clone());
        initial_refs.history.insert(
            (entry_id, oldest_hist_key.clone()),
            vec![("id_ed25519".to_string(), "0".to_string())],
        );

        let initial_bytes = crate::kdbx_attachments::inject_binary_refs_into_kdbx4(
            &raw,
            Some(password),
            None,
            &initial_refs,
        )
        .unwrap();
        fs::write(&path, &*initial_bytes).unwrap();

        let mut vault =
            KdbxVault::open(&path, Zeroizing::new(password.to_string()), None, true).unwrap();

        // Perform 5 edits across stage_edit+commit, update_entry+save, and replace_password+save
        // so history_max_items=2 prunes oldest snapshots multiple times.
        let staged1 = vault
            .stage_edit(
                &VaultEditSpec::UpdateEntry {
                    entry_id,
                    title: None,
                    username: None,
                    url: None,
                    notes: Some("v2".to_string()),
                    password: None,
                    generate_password: false,
                },
                true,
            )
            .unwrap();
        staged1.commit(&mut vault).unwrap();

        let staged2 = vault
            .stage_edit(
                &VaultEditSpec::ReplacePassword {
                    entry_id,
                    password: Some(SecretText::new("pass-3")),
                    generate_password: false,
                },
                true,
            )
            .unwrap();
        staged2.commit(&mut vault).unwrap();

        vault
            .update_entry(
                entry_id,
                UpdateEntryInput {
                    notes: Some("v4".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        vault.save().unwrap();

        vault
            .replace_password(entry_id, Zeroizing::new("pass-5".to_string()))
            .unwrap();
        vault.save().unwrap();

        let staged5 = vault
            .stage_edit(
                &VaultEditSpec::UpdateEntry {
                    entry_id,
                    title: Some("Prod Host Final".to_string()),
                    username: None,
                    url: None,
                    notes: Some("v6".to_string()),
                    password: None,
                    generate_password: false,
                },
                false,
            )
            .unwrap();
        staged5.commit(&mut vault).unwrap();

        // Live vault should have pruned stale history keys to exactly the 2 retained snapshots.
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 2);
        assert_eq!(vault.entry_binary_refs.history.len(), 2);
        assert!(
            !vault
                .entry_binary_refs
                .history
                .contains_key(&(entry_id, oldest_hist_key.clone())),
            "pruned oldest snapshot key should be removed from live entry_binary_refs"
        );

        // Reload fresh from disk and verify active + ALL remaining history snapshots kept exact refs!
        let reopened =
            KdbxVault::open(&path, Zeroizing::new(password.to_string()), None, false).unwrap();
        assert_eq!(reopened.entry_history_count(entry_id).unwrap(), 2);
        assert_eq!(reopened.entry_notes(entry_id).unwrap(), "v6");
        assert_eq!(
            reopened.entry_password(entry_id).unwrap().as_str(),
            "pass-5"
        );
        assert_eq!(
            reopened
                .entry_attachment(entry_id, "id_ed25519")
                .unwrap()
                .as_slice(),
            key_bytes.as_slice()
        );
        assert_eq!(
            reopened
                .entry_attachment(entry_id, "id_ed25519-cert.pub")
                .unwrap()
                .as_slice(),
            cert_bytes.as_slice()
        );
        assert_eq!(
            reopened.entry_binary_refs.active.get(&entry_id),
            Some(&expected_active_refs)
        );

        let (reopened_entry, _, _) =
            find_active_entry(&reopened.database.root, None, entry_id).unwrap();
        let remaining_keys: HashSet<String> = reopened_entry
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(entry_last_mod_key)
            .collect();
        assert_eq!(remaining_keys.len(), 2);
        assert_eq!(reopened.entry_binary_refs.history.len(), 2);
        for mod_key in &remaining_keys {
            assert_eq!(
                reopened
                    .entry_binary_refs
                    .history
                    .get(&(entry_id, mod_key.clone())),
                Some(&expected_active_refs),
                "remaining history snapshot {mod_key} lost its <Binary> references"
            );
        }

        // Verify `verify_saved_attachments` ignores legitimately pruned history keys in
        // `expected_binary_refs`, while STILL failing closed if any STILL-PRESENT snapshot loses a ref.
        let saved_bytes = fs::read(&path).unwrap();
        let mut refs_with_pruned_key = reopened.entry_binary_refs.clone();
        refs_with_pruned_key.history.insert(
            (entry_id, oldest_hist_key),
            vec![("id_ed25519".to_string(), "0".to_string())],
        );
        verify_saved_attachments(
            &saved_bytes,
            &reopened.database,
            &key_material,
            &refs_with_pruned_key,
            &reopened.attachments,
        )
        .expect("legitimately pruned history key should be skipped by verify_saved_attachments");

        // Build saved bytes that keep active <Binary> refs but omit ONE still-present history snapshot's refs.
        let mut raw_current = Vec::new();
        reopened
            .database
            .save(&mut raw_current, key_material.to_database_key().unwrap())
            .unwrap();
        let mut missing_one_hist = reopened.entry_binary_refs.clone();
        let dropped_key = missing_one_hist.history.keys().next().unwrap().clone();
        missing_one_hist.history.remove(&dropped_key);
        let corrupted_bytes = crate::kdbx_attachments::inject_binary_refs_into_kdbx4(
            &raw_current,
            Some(password),
            None,
            &missing_one_hist,
        )
        .unwrap();
        let err = verify_saved_attachments(
            &corrupted_bytes,
            &reopened.database,
            &key_material,
            &reopened.entry_binary_refs,
            &reopened.attachments,
        );
        assert!(
            matches!(err, Err(VaultError::SaveFailed(_))),
            "still-present history snapshot losing a <Binary> ref must fail closed, got {err:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn new_kdbx_file_has_owner_only_ntfs_acl_and_replace_preserves_it() {
        use core::ffi::c_void;

        const SE_FILE_OBJECT: u32 = 1;
        const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
        const SDDL_REVISION_1: u32 = 1;

        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn GetNamedSecurityInfoW(
                object_name: *const u16,
                object_type: u32,
                security_info: u32,
                owner: *mut *mut c_void,
                group: *mut *mut c_void,
                dacl: *mut *mut c_void,
                sacl: *mut *mut c_void,
                security_descriptor: *mut *mut c_void,
            ) -> u32;
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                security_descriptor: *mut c_void,
                requested_string_sd_revision: u32,
                security_information: u32,
                string_security_descriptor: *mut *mut u16,
                string_sd_len: *mut u32,
            ) -> i32;
        }

        fn read_sddl(path: &Path) -> String {
            let path_w = to_wide_null(path);
            let mut sd: *mut c_void = std::ptr::null_mut();
            let err = unsafe {
                GetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut sd,
                )
            };
            assert_eq!(err, 0, "GetNamedSecurityInfoW failed: {err}");
            assert!(!sd.is_null());

            let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
            let mut sddl_len: u32 = 0;
            let ok = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut sddl_ptr,
                    &mut sddl_len,
                )
            };
            unsafe {
                LocalFree(sd);
            }
            assert_ne!(
                ok, 0,
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"
            );
            assert!(!sddl_ptr.is_null());
            let sddl = String::from_utf16(unsafe {
                std::slice::from_raw_parts(sddl_ptr, sddl_len as usize)
            })
            .unwrap()
            .trim_end_matches('\0')
            .to_string();
            unsafe {
                LocalFree(sddl_ptr.cast::<c_void>());
            }
            sddl
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner_only_vault.kdbx");
        let mut vault = KdbxVault::create_new(
            "ACL Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new("acl-pass".to_string()),
            None,
            true,
        )
        .unwrap();
        let gid = vault.create_group(None, "Secrets").unwrap();
        let eid = vault
            .create_entry(
                gid,
                CreateEntryInput {
                    title: "Entry".to_string(),
                    password: Some(Zeroizing::new("pw1".to_string())),
                    ..Default::default()
                },
            )
            .unwrap();
        vault.save_to_new_file(&path).unwrap();

        let initial_sddl = read_sddl(&path);
        // Extract owner SID from `O:<SID>D:...`
        let owner_sid = initial_sddl
            .strip_prefix("O:")
            .and_then(|rest| rest.split("D:").next())
            .expect("expected O:<SID>D:... in SDDL");
        let dacl_part = initial_sddl
            .split("D:")
            .nth(1)
            .expect("expected D: section in SDDL");
        assert!(
            dacl_part.starts_with('P'),
            "expected protected DACL (no inherited ACEs), got SDDL: {initial_sddl}"
        );
        // Must have exactly one ACE granting FA to owner_sid only.
        let aces: Vec<&str> = dacl_part
            .split('(')
            .skip(1)
            .map(|s| s.trim_end_matches(')'))
            .collect();
        assert_eq!(
            aces,
            vec![format!("A;;FA;;;{owner_sid}").as_str()],
            "expected single owner-only FA ACE, got SDDL: {initial_sddl}"
        );

        // Save via `save()` (ReplaceFileW with REPLACEFILE_WRITE_THROUGH only) and verify ACL preserved.
        vault
            .update_entry(
                eid,
                UpdateEntryInput {
                    notes: Some("edited-1".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        vault.save().unwrap();
        assert_eq!(
            read_sddl(&path),
            initial_sddl,
            "save() must preserve owner-only NTFS ACL via ReplaceFileW"
        );

        // Save via `stage_edit` + `commit` and verify ACL preserved.
        let staged = vault
            .stage_edit(
                &VaultEditSpec::UpdateEntry {
                    entry_id: eid,
                    title: None,
                    username: None,
                    url: None,
                    notes: Some("edited-2".to_string()),
                    password: None,
                    generate_password: false,
                },
                true,
            )
            .unwrap();
        staged.commit(&mut vault).unwrap();
        assert_eq!(
            read_sddl(&path),
            initial_sddl,
            "stage_edit + commit must preserve owner-only NTFS ACL via ReplaceFileW"
        );
    }
}
