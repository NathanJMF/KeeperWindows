//! Credential revision hashing and vault file SHA-256 fingerprinting.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{VaultError, VaultResult};

/// Domain separator prefix matching Linux `workspace.py::Registration.credential_revision`.
pub const CREDENTIAL_REVISION_PREFIX: &str = "Keeper credential-use revision v1";

/// Compute the deterministic credential-use revision digest for an entry:
/// `sha256("Keeper credential-use revision v1\0" + epoch_or_vault_id + "\0" + entry_uuid + "\0" + entry_nonce)`
/// formatted as lowercase 64-character hexadecimal.
pub fn credential_revision(epoch_or_vault_id: &str, entry_uuid: &str, entry_nonce: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CREDENTIAL_REVISION_PREFIX.as_bytes());
    hasher.update(b"\0");
    hasher.update(epoch_or_vault_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(entry_uuid.as_bytes());
    hasher.update(b"\0");
    hasher.update(entry_nonce.as_bytes());
    hex::encode(hasher.finalize())
}

/// Typed `Uuid` wrapper around [`credential_revision`] guaranteeing canonical
/// lowercase hyphenated UUID formatting matching Python's `uuid_text(...)`.
pub fn credential_revision_uuids(
    epoch_or_vault_id: Uuid,
    entry_uuid: Uuid,
    entry_nonce: Option<Uuid>,
) -> String {
    let epoch = epoch_or_vault_id.hyphenated().to_string();
    let entry = entry_uuid.hyphenated().to_string();
    let nonce = entry_nonce
        .map(|n| n.hyphenated().to_string())
        .unwrap_or_default();
    credential_revision(&epoch, &entry, &nonce)
}

/// Compute lowercase SHA-256 hex digest of an in-memory byte slice.
pub fn bytes_fingerprint(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Compute lowercase SHA-256 hex digest of a regular, non-symlink file on disk.
pub fn file_fingerprint(path: impl AsRef<Path>) -> VaultResult<String> {
    let path = path.as_ref();
    let link_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            VaultError::MissingFile("database".to_string())
        } else {
            VaultError::Io(err)
        }
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(VaultError::MissingFile("database".to_string()));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW ensures symlink swaps between metadata check and open fail immediately.
        options.custom_flags(0x20000); // O_NOFOLLOW on Linux
    }

    let mut file = options.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            VaultError::MissingFile("database".to_string())
        } else {
            VaultError::Io(err)
        }
    })?;

    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(VaultError::MissingFile("database".to_string()));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}
