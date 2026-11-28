//! Self-contained error types for `keeper-vault`.
//!
//! All error messages are sanitized user-facing descriptions and MUST NEVER include
//! passwords, keyfile contents, TOTP secrets, or decrypted entry notes.

use thiserror::Error;
use uuid::Uuid;

/// Result alias for vault operations.
pub type VaultResult<T> = Result<T, VaultError>;

/// Safe, user-facing vault error matching Linux Keeper worker error semantics.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Master password or key file was rejected by the KDBX database.
    #[error("The database rejected the password or key file.")]
    InvalidCredentials,

    /// Two or more groups or entries share the same UUID.
    #[error("The database has duplicate {kind} IDs ({uuid}).")]
    DuplicateUuid {
        /// Either `"group"` or `"entry"`.
        kind: &'static str,
        /// The colliding UUID.
        uuid: Uuid,
    },

    /// Read-only or unsupported database format version (e.g., KDBX 3.1 when editing).
    #[error("Keeper edits KDBX 4 vaults. This vault remains read-only ({0}).")]
    UnsupportedVersion(String),

    /// Vault was opened read-only or file permissions prevent writing.
    #[error("This vault file is read-only.")]
    ReadOnly,

    /// Recycle operation requested when `Meta/RecycleBinEnabled` is not enabled.
    #[error("Enable the vault's recycle bin before removing items.")]
    RecycleBinDisabled,

    /// Agent tried to place or move an entry directly under the vault root group.
    #[error("Choose a named group for the entry. Agents cannot create or move entries directly under the vault root.")]
    ChooseEntryGroup,

    /// Moving a group into itself or one of its descendants would create a cycle.
    #[error("Choose a destination outside the group you are moving.")]
    Cycle,

    /// Invalid input field, XML control characters, or malformed request.
    #[error("Invalid vault input: {0}")]
    InvalidInput(String),

    /// Requested group, entry, attribute, or attachment does not exist or is in the recycle bin.
    #[error("Unavailable vault item: {0}")]
    NotFound(String),

    /// Underlying `.kdbx` file changed on disk outside the unlocked session.
    #[error("The KeePass file changed on disk. Unlock it again before editing.")]
    VaultChanged,

    /// Another operation or process holds the vault edit lock.
    #[error("Another process is saving this vault. Try again.")]
    Busy,

    /// Operation was aborted or vault locked before commit completed.
    #[error("The vault locked or access changed before the edit could be saved.")]
    Cancelled,

    /// Resulting response or snapshot exceeds `RESPONSE_LIMIT`.
    #[error("The resulting vault snapshot is too large.")]
    TooLarge,

    /// Database or key file path is missing, a symlink, or not a regular file.
    #[error("The {0} is missing or unreadable.")]
    MissingFile(String),

    /// KDBX parsing, integrity, or cryptographic error.
    #[error("The database could not be opened: {0}")]
    FormatOrCrypto(String),

    /// Atomic publish or persistence failure.
    #[error("Could not save the vault: {0}")]
    SaveFailed(String),

    /// Underlying filesystem I/O failure.
    #[error("Vault I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Isolated worker subprocess IPC or protocol failure.
    #[error("Vault worker error: {0}")]
    Worker(String),
}

impl VaultError {
    /// Wire/worker error code matching Linux Keeper `vault.py` / `protocol.py`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "credentials",
            Self::DuplicateUuid { .. } => "ambiguous",
            Self::UnsupportedVersion(_) => "version",
            Self::ReadOnly => "read_only",
            Self::RecycleBinDisabled => "recycle_disabled",
            Self::ChooseEntryGroup => "choose_entry_group",
            Self::Cycle => "cycle",
            Self::InvalidInput(_) => "invalid",
            Self::NotFound(_) => "unavailable",
            Self::VaultChanged => "changed",
            Self::Busy => "busy",
            Self::Cancelled => "cancelled",
            Self::TooLarge => "too_large",
            Self::MissingFile(_) => "unavailable",
            Self::FormatOrCrypto(_) => "invalid",
            Self::SaveFailed(_) => "save_failed",
            Self::Io(_) => "unavailable",
            Self::Worker(_) => "worker_error",
        }
    }
}
